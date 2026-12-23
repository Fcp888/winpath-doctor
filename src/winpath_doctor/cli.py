"""Console entry point. A provider can be injected without touching Windows."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .analyze import scan, which
from .changes import apply, backup, changes, clean, load_backup
from .invisible import safe
from .model import EnvProvider
from .render import dashboard, export, markdown, terminal
from .windows import WindowsProvider


def parser():
    root = argparse.ArgumentParser(prog="winpath-doctor", allow_abbrev=False)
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
                    with args.markdown_out.open("x", encoding="utf-8") as file:
                        file.write(markdown(data))
                if args.report:
                    html = dashboard(data)
                    with args.report.open("x", encoding="utf-8") as file:
                        file.write(html)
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
                with args.output.open("x", encoding=encoding, newline="\r\n") as file:
                    file.write(script)
            else:
                sys.stdout.write(script)
        else:
            target = (clean(snapshot, args.scope, args.strip_quotes, args.strip_invisible)
                      if args.action == "clean" else load_backup(args.file))
            plan = changes(snapshot, target, args.scope)
            if not plan:
                print("No changes.")
                return 0
            print("\n".join(c.diff() for c in plan), flush=True)
            if not args.apply:
                print("Dry run. Review the diff and pass --apply to write.")
                return 0
            directory = backup_dir or Path.home() / ".winpath-doctor" / "backups"
            saved = apply(provider, snapshot, plan, directory)
            print(f"Applied. Recovery snapshot: {saved}\nOpen a fresh terminal from a refreshed parent.")
        return 0
    except (OSError, ValueError, RecursionError) as exc:
        print(f"winpath-doctor: {safe(str(exc))}", file=sys.stderr)
        return 2
