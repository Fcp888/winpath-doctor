"""Console entry point. A provider can be injected without touching Windows."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .analyze import scan, which
from .changes import apply, backup, changes, clean, load_backup, skipped_hints
from .invisible import safe
from .model import EnvProvider
from .render import dashboard, export, markdown, terminal
from .windows import WindowsProvider

HELP_EPILOG = """Examples (read-only unless you pass --apply):
  winpath-doctor scan                                 # audit PATH and common tools
  winpath-doctor which python                         # see which python wins (try node, git)
  winpath-doctor clean --scope user --strip-quotes    # preview safe cleanup (no writes)
  winpath-doctor rollback before.json --scope user    # preview restoring a backup (no writes)

Exit codes: 0 ok (even with findings) | 1 command not found | 2 input or runtime error"""


def _write_new(path: Path, content: str, *, encoding: str = "utf-8", newline: str | None = None) -> None:
    with path.open("x", encoding=encoding, newline=newline) as file:
        file.write(content)


def _format_error(exc: Exception, args: argparse.Namespace) -> str:
    if isinstance(exc, FileExistsError) and exc.filename:
        return f"Output file already exists (refusing to overwrite): {exc.filename}. Choose a new filename."
    if isinstance(exc, FileNotFoundError):
        if args.action == "rollback" and exc.filename == str(args.file):
            return (
                f"Backup file not found: {args.file}. Check the path, "
                "or create one with 'winpath-doctor backup -o before.json'."
            )
        if exc.filename:
            return f"Path not found: {exc.filename}. Check that the file and its parent folder exist."
    if isinstance(exc, IsADirectoryError) and exc.filename:
        return f"Expected a file, got a directory: {exc.filename}."
    if isinstance(exc, json.JSONDecodeError) and args.action == "rollback":
        return (
            f"Backup file is not valid JSON ({args.file}): {exc.msg}. "
            "Use a snapshot created by 'winpath-doctor backup'."
        )
    if isinstance(exc, UnicodeDecodeError) and args.action == "rollback":
        return (
            f"Backup file is not valid UTF-8 ({args.file}). "
            "Use a snapshot created by 'winpath-doctor backup'."
        )
    if isinstance(exc, RecursionError):
        return "Unexpected recursion while processing input. Check for malformed paths or variable loops."
    if isinstance(exc, PermissionError) and "Access denied for" not in str(exc):
        return f"{exc} Check permissions, pick a writable path, or try --scope user."
    return str(exc)


def parser():
    root = argparse.ArgumentParser(
        prog="winpath-doctor",
        description="Inspect Windows PATH, trace command shadows, and safely undo registry changes.",
        epilog=HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    root.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    root.add_argument("--no-color", action="store_true")
    subs = root.add_subparsers(dest="action", required=True)
    for action, help_text in (
        ("scan", "inspect persistent PATH and process drift"),
        ("which", "trace command candidates in both PATHs"),
    ):
        p = subs.add_parser(action, help=help_text, allow_abbrev=False)
        p.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS)
        p.add_argument("--json", action="store_true", help="print machine-readable JSON")
        p.add_argument("--include-network", action="store_true",
                       help="also probe network paths (may connect to remote hosts)")
        if action == "scan":
            p.add_argument("--all-shadows", action="store_true", help="inspect all command names")
            p.add_argument("--report", type=Path, help="write a new offline HTML file")
            p.add_argument("--markdown-out", type=Path, metavar="FILE",
                           help="write a new Markdown issue summary")
            p.add_argument("--profiles", action="store_true",
                           help="check both user PowerShell profiles as text only")
            p.add_argument("--profile", action="append", metavar="PATH",
                           help="check only specified local profiles as text (repeatable)")
        else:
            p.add_argument("command")
    p = subs.add_parser("backup", help="save a new raw snapshot", allow_abbrev=False)
    p.add_argument("-o", "--output", required=True, type=Path)
    for action, help_text in (
        ("clean", "preview safe PATH edits"),
        ("rollback", "verify a backup and preview restoration"),
    ):
        p = subs.add_parser(action, help=help_text, allow_abbrev=False)
        mode = p.add_mutually_exclusive_group()
        mode.add_argument("--dry-run", action="store_true", help="preview only (default)")
        mode.add_argument("--apply", action="store_true", help="back up then write changes")
        p.add_argument("--scope", choices=("user", "machine", "both"), default="both")
        if action == "clean":
            p.add_argument("--strip-quotes", action="store_true",
                           help="remove enclosing quotes except around semicolons")
            p.add_argument("--strip-invisible", action="store_true",
                           help="remove Unicode format and control characters before cleanup")
        else:
            p.add_argument("file", type=Path)
    p = subs.add_parser("export", help="emit a process-only environment script", allow_abbrev=False)
    p.add_argument("--format", choices=("ps1", "cmd"), required=True)
    p.add_argument("-o", "--output", type=Path, help="create script instead of printing")
    return root


def main(argv=None, *, provider: EnvProvider | None = None, backup_dir: Path | None = None) -> int:
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            reconfigure = getattr(stream, "reconfigure", None)
            if reconfigure is not None:
                try:
                    reconfigure(encoding="utf-8", errors="backslashreplace")
                except Exception:
                    pass
    args = parser().parse_args(argv)
    try:
        if provider is None:
            provider = WindowsProvider()
        snapshot = provider.read()
        if args.action in ("scan", "which"):
            if args.action == "scan":
                profiles = args.profile or ([] if args.profiles else None)
                data = scan(snapshot, args.all_shadows, args.include_network, profiles=profiles)
                if args.markdown_out:
                    _write_new(args.markdown_out, markdown(data))
                if args.report:
                    _write_new(args.report, dashboard(data))
            else:
                data = which(snapshot, args.command, args.include_network)
            color = not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()
            print(json.dumps(data, indent=2) if args.json else terminal(data, color))
            if args.action == "which" and not (data["registry"]["hits"] or data["process"]["hits"]):
                return 1
        elif args.action == "backup":
            backup(snapshot, args.output)
            print(f"Saved {args.output}")
        elif args.action == "export":
            script = export(snapshot, args.format)
            if args.output:
                encoding = "utf-8-sig" if args.format == "ps1" else "ascii"
                _write_new(args.output, script, encoding=encoding, newline="\r\n")
            else:
                sys.stdout.write(script)
        else:
            target = (clean(snapshot, args.scope, args.strip_quotes, args.strip_invisible)
                      if args.action == "clean" else load_backup(args.file))
            plan = changes(snapshot, target, args.scope)
            if not plan:
                print("No changes.")
                if args.action == "clean":
                    for hint in skipped_hints(
                        snapshot, args.scope, args.strip_quotes, args.strip_invisible
                    ):
                        print(hint)
                return 0
            print("\n".join(c.diff() for c in plan), flush=True)
            if not args.apply:
                print(
                    "Dry run — nothing was written. Review the diff above and pass --apply "
                    "to write (a backup is created automatically)."
                )
                return 0
            directory = backup_dir or Path.home() / ".winpath-doctor" / "backups"
            saved = apply(provider, snapshot, plan, directory)
            print(f"Applied. Recovery snapshot: {saved}\nOpen a fresh terminal from a refreshed parent.")
        return 0
    except (OSError, ValueError, RecursionError) as exc:
        print(f"winpath-doctor: {safe(_format_error(exc, args))}", file=sys.stderr)
        return 2
