"""Read-only reports. Resolution is directory-first, then extension-first."""

from __future__ import annotations

import ntpath
import os
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass

from .invisible import is_invisible, safe
from .model import SCOPES, PathSnapshot
from .paths import (
    DEFAULT_EXT, REFERENCE, Entry, entries, environment, key, persistent,
    probe, split, units, unquote,
)
from .profiles import inspect_profiles

LENGTH_LIMITS = (1024, 2048, 4096, 32767)
COMMON = frozenset(
    "python python3 py pip pip3 node npm npx pnpm yarn git java javac gcc g++ "
    "clang cmake code ffmpeg go rustc cargo dotnet adb docker pwsh ssh curl".split()
)

STATUS = {
    "empty": ("WARN", "Empty PATH segment"),
    "missing": ("ERROR", "Directory does not exist"),
    "not_dir": ("ERROR", "Expected a directory, found a file"),
    "malformed": ("ERROR", "Unbalanced or embedded quote"),
    "relative": ("WARN", "Relative path depends on the working directory"),
    "network": ("INFO", "Skipped network path (see --include-network)"),
    "device": ("INFO", "Skipped device or extended-length namespace"),
    "unavailable": ("WARN", "Cannot verify directory or drive"),
}


def extensions(text: str) -> list[str]:
    return list(dict.fromkeys(
        part.lower() for part in text.split(";") if re.fullmatch(r"\.[\w+-]+", part)
    ))


@dataclass(frozen=True)
class Hit:
    path: str
    source: str
    alias: bool


def possible_alias(item, folder: str) -> bool:
    if ntpath.basename(folder.rstrip("/\\")).lower() != "windowsapps":
        return False
    try:
        return item.stat(follow_symlinks=False).st_size == 0
    except OSError:
        return False


def resolve(rows, exts, warn, command=None, all_shadows=False):
    """Enumerate each distinct directory once. Never launch a candidate."""
    if command is not None:
        if not command.strip() or re.search(r'[\\/:*?"<>|\x00-\x1f]', command):
            raise ValueError("Pass a command name without a path or wildcards")
        command = command.lower()
    exact = command and ntpath.splitext(command)[1] in {*exts, ".exe", ".com", ".bat", ".cmd"}
    wanted = {command} if command else COMMON
    found = defaultdict(list)
    seen = set()
    rank = {ext: i for i, ext in enumerate(exts)}
    for row in rows:
        if row.status != "ok" or key(row.path) in seen:
            continue
        seen.add(key(row.path))
        matches = []
        try:
            with os.scandir(row.path) as files:
                for item in files:
                    name = item.name.lower()
                    stem, ext = ntpath.splitext(name)
                    executable = ext in rank
                    target = name if exact else stem
                    selected = (executable or exact) and (target in wanted or all_shadows)
                    if not selected and name not in wanted and not (
                        not command and ext in {".exe", ".com", ".bat", ".cmd"}
                    ):
                        continue
                    try:
                        if item.is_dir():
                            warn("WARN", "directory_collision", row.label,
                                 "Directory resembles a command", item.path)
                            continue
                        if not selected:
                            continue
                        alias = possible_alias(item, row.path)
                        if not alias and not item.is_file():
                            continue
                    except OSError:
                        warn("WARN", "unreadable", row.label, "Cannot inspect candidate", item.path)
                        continue
                    if alias:
                        warn("INFO", "store_alias", row.label,
                             "Possible WindowsApps execution alias (0 bytes)", item.path)
                    matches.append((rank.get(ext, 0), target, Hit(item.path, row.label, alias)))
        except OSError:
            warn("WARN", "unreadable", row.label, "Cannot list directory", row.path)
        for _, name, hit in sorted(matches, key=lambda x: (x[0], x[2].path)):
            found[name].append(asdict(hit))
    return {
        name: found[name] for name in sorted(found.keys() | wanted)
        if name in wanted or len(found[name]) > 1
    }


def process_values(snapshot):
    env = {k.upper(): v for k, v in snapshot.env.items()}
    return env.get("PATH"), env.get("PATHEXT", DEFAULT_EXT)


def check_invisible(rows, current, warn):
    """Report each stored segment once, even if a variable expands to a list."""
    def check(source, text, origin, already_reported=""):
        points = dict.fromkeys(
            f"U+{ord(c):04X}" for c in text if is_invisible(c) and c not in already_reported
        )
        if points:
            warn("WARN", "invisible_char", source,
                 f"Invisible characters in {origin}: {', '.join(points)}", safe(text))

    checked = set()
    persistent_paths = set()
    for row in rows:
        persistent_paths.add(row.path)
        if row.label not in checked:
            check(row.label, row.raw, "PATH")
            checked.add(row.label)
        if row.path != unquote(row.raw):
            check(row.label, row.path, "expanded PATH", already_reported=row.raw)
    if current is not None:
        for index, raw in enumerate(split(current), 1):
            if unquote(raw) not in persistent_paths:
                check(f"process[{index}]", raw, "process PATH")


def _issue(level: str, code: str, source: str, message: str, detail: str = "") -> dict:
    return dict(level=level, code=code, source=source, message=message, detail=detail)


def _check_lengths_and_vars(snapshot: PathSnapshot, env: dict[str, str], path: str,
                            current: str | None, lengths: dict[str, int], warn) -> None:
    def check_length(source: str, text: str) -> None:
        count = units(text)
        lengths[source] = count
        for limit in LENGTH_LIMITS:
            if count >= limit * 0.9:
                label = {1024: "setx truncation risk", 32767: "variable size limit"}.get(
                    limit, "tool compatibility threshold"
                )
                warn("WARN", f"length_{limit}", source, f"{count} UTF-16 units / {limit} ({label})")

    for scope in SCOPES:
        for name in ("PATH", "PATHEXT"):
            value = getattr(snapshot.values(scope), name)
            if value is None:
                continue
            source = f"{scope}.{name}"
            check_length(source, value.raw)
            refs = {ref for part in split(value.raw) for ref in REFERENCE.findall(part)}
            if refs and value.type == "REG_SZ":
                warn("ERROR", "literal_variable", source, "REG_SZ keeps %VAR% literal", value.raw)
            for ref in sorted(refs):
                if ref.upper() not in env or REFERENCE.search(env[ref.upper()]):
                    warn("ERROR", "unresolved", source,
                         "Undefined, nested or self-referential variable", f"%{ref}%")
    check_length("merged.PATH", path)
    if current is not None:
        check_length("process.PATH", current)


def _check_drift(rows, current: str | None, ext: str, current_ext: str, warn) -> None:
    expected = [key(row.path) for row in rows]
    actual = [key(unquote(p)) for p in split(current)] if current is not None else []
    if expected != actual:
        for code, a, b, message in (
            ("process_only", actual, expected, "Only in current process"),
            ("registry_only", expected, actual, "Only in persistent PATH"),
        ):
            for item in (Counter(a) - Counter(b)).elements():
                warn("INFO", code, "PATH", message, item or "(empty)")
        if Counter(actual) == Counter(expected):
            warn("INFO", "order_drift", "PATH", "Process search order differs")
    if current_ext.lower() != ext.lower():
        warn("INFO", "pathext_drift", "PATHEXT", "Process PATHEXT differs", current_ext)


def which(snapshot: PathSnapshot, command: str, network=False):
    problems = []

    def warn(level, code, source, message, detail=""):
        problems.append(_issue(level, code, source, message, detail))

    path, ext = process_values(snapshot)
    process = []
    if path is not None:
        for i, raw in enumerate(split(path), 1):
            folder = unquote(raw)
            process.append(Entry("process", i, raw, folder, probe(folder, network)))
    registry = entries(snapshot, network)
    check_invisible(registry, path, warn)
    for row in registry + process:
        if row.status != "ok":
            warn("INFO", row.status, row.label, "Skipped " + row.status, row.raw)
    result = {"command": command, "issues": problems}
    for name, rows, suffixes in (
        ("registry", registry, persistent(snapshot)[1]), ("process", process, ext)
    ):
        exts = extensions(suffixes)
        result[name] = {"extensions": exts, "hits": resolve(rows, exts, warn, command)[command.lower()]}
    return result


def scan(snapshot: PathSnapshot, all_shadows=False, network=False, *, profiles=None):
    """Profiles are opt-in. An empty sequence selects the two user defaults."""
    rows = entries(snapshot, network)
    env = environment(snapshot)
    path, ext = persistent(snapshot)
    current, current_ext = process_values(snapshot)
    issues = []
    lengths = {}

    def warn(level, code, source, message, detail=""):
        issues.append(_issue(level, code, source, message, detail))

    _check_lengths_and_vars(snapshot, env, path, current, lengths, warn)
    exts = extensions(ext)
    if len(exts) != len(ext.split(";")):
        warn("WARN", "invalid_pathext", "PATHEXT", "Empty, repeated or unsupported extension", ext)
    if ".exe" not in exts:
        warn("WARN", "no_exe", "PATHEXT", "Missing .EXE", ext)
    check_invisible(rows, current, warn)
    seen = {}
    for row in rows:
        if '"' in row.raw:
            warn("WARN", "quoted", row.label, "Quoted PATH segment", row.raw)
        if row.status in STATUS:
            level, message = STATUS[row.status]
            warn(level, row.status, row.label, message, row.path)
        if row.path and row.status not in ("unexpanded", "malformed", "empty"):
            first = seen.setdefault(key(row.path), row.label)
            if first != row.label:
                warn("WARN", "duplicate", row.label, f"Repeats {first}", row.path)

    _check_drift(rows, current, ext, current_ext, warn)

    commands = resolve(rows, exts, warn, all_shadows=all_shadows)
    for name, hits in commands.items():
        if len(hits) > 1:
            warn("WARN", "shadow", name, f"{len(hits)} candidates, first wins", hits[0]["path"])
    profile_info = None
    if profiles is not None:
        profile_info = inspect_profiles(env, profiles, commands, warn)
    counts = Counter(item["level"] for item in issues)
    return {
        "summary": {level: counts[level] for level in ("ERROR", "WARN", "INFO")},
        "registry": {s: asdict(snapshot.values(s)) for s in SCOPES},
        "entries": [asdict(row) for row in rows],
        "extensions": exts,
        "lengths": lengths,
        "profiles": profile_info,
        "commands": commands,
        "issues": issues,
    }
