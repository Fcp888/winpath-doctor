"""Interpret registry values without discarding the spelling needed for rollback."""

from __future__ import annotations

import ctypes
import ntpath
import os
import re
import stat
from dataclasses import dataclass

from .model import SCOPES, PathSnapshot, Value

REFERENCE = re.compile(r"%([^%]+)%")
DEFAULT_EXT = ".COM;.EXE;.BAT;.CMD"


def units(text: str) -> int:
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def key(path: str) -> str:
    # Do not conflate drive-relative C: with C:\, or resolve links / "..".
    path = path.replace("/", "\\").lower()
    drive, tail = ntpath.splitdrive(path)
    return drive + (tail.rstrip("\\") or ("\\" if tail else ""))


def split(value: str) -> list[str]:
    parts, start, quoted = [], 0, False
    for i, char in enumerate(value):
        if char == '"':
            quoted = not quoted
        elif char == ";" and not quoted:
            parts.append(value[start:i])
            start = i + 1
    parts.append(value[start:])
    return parts


def unquote(raw: str) -> str:
    if raw.startswith('"') and raw.endswith('"') and raw.count('"') == 2:
        return raw[1:-1]
    return raw


def expand(value: Value | None, env: dict[str, str]) -> str:
    if value is None:
        return ""
    if value.type == "REG_SZ":
        return value.raw
    return REFERENCE.sub(lambda m: env.get(m[1].upper(), m[0]), value.raw)


def environment(snapshot: PathSnapshot) -> dict[str, str]:
    env = {k.upper(): v for k, v in snapshot.env.items()}
    # Do not recursively inject the current process PATH into persistent PATH.
    env.pop("PATH", None)
    env.pop("PATHEXT", None)
    return env


def persistent(snapshot: PathSnapshot) -> tuple[str, str]:
    env = environment(snapshot)
    path = ";".join(
        expand(v, env) for s in SCOPES if (v := snapshot.values(s).PATH) is not None
    )
    ext = snapshot.user.PATHEXT or snapshot.machine.PATHEXT
    return path, expand(ext, env) if ext else DEFAULT_EXT


def drive_kind(path: str) -> str:
    normalized = path.replace("/", "\\")
    if normalized.startswith(("\\\\?\\", "\\\\.\\", "\\??\\")):
        return "device"
    if normalized.startswith("\\\\"):
        return "network"
    if os.name != "nt":
        return "fixed" if os.path.isabs(path) else "relative"
    drive, tail = ntpath.splitdrive(path)
    if not drive or not tail.startswith(("\\", "/")):
        return "relative"
    get_type = ctypes.windll.kernel32.GetDriveTypeW
    return {3: "fixed", 4: "network"}.get(get_type(drive + "\\"), "other")


def probe(path: str, network: bool = False) -> str:
    if not path.strip():
        return "empty"
    if '"' in path:
        return "malformed"
    if REFERENCE.search(path):
        return "unexpanded"
    kind = drive_kind(path)
    if kind in ("relative", "device") or (kind == "network" and not network):
        return kind
    try:
        return "ok" if stat.S_ISDIR(os.stat(path).st_mode) else "not_dir"
    except (FileNotFoundError, NotADirectoryError):
        return "missing" if kind == "fixed" else "unavailable"
    except (OSError, ValueError):
        return "unavailable"


@dataclass(frozen=True)
class Entry:
    scope: str
    index: int
    raw: str
    path: str
    status: str

    @property
    def label(self):
        return f"{self.scope}[{self.index}]"


def entries(snapshot: PathSnapshot, network: bool = False) -> list[Entry]:
    result = []
    env = environment(snapshot)
    for scope in SCOPES:
        value = snapshot.values(scope).PATH
        if value is None:
            continue
        for i, raw in enumerate(split(value.raw), 1):
            expanded = expand(Value(raw, value.type), env)
            for part in split(expanded):
                path = unquote(part)
                result.append(Entry(scope, i, raw, path, probe(path, network)))
    return result
