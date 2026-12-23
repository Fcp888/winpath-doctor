"""Bounded local text inspection. No shell, command resolution or script loading."""

from __future__ import annotations

import codecs
import os
import re
import stat
from pathlib import Path

from .paths import drive_kind

MAX_BYTES = 256 * 1024
NOTE = ("PowerShell static hints only. Cannot evaluate conditionals or follow "
        "dot-sourced scripts. PATH candidate order is unchanged.")


def _decode(data: bytes) -> str:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    # BOM-less UTF-16 has NULs in the high bytes of ASCII command names.
    if b"\0" in data:
        little = data[1::2].count(0) > data[::2].count(0)
        return data.decode("utf-16-le" if little else "utf-16-be")
    return data.decode("utf-8-sig")


def _read(filename) -> str | None:
    try:
        raw = os.fspath(filename)
        if raw.replace("/", "\\").startswith(("\\\\", "\\??\\")):
            return None
        path = Path(os.path.abspath(raw))
        if drive_kind(str(path)) != "fixed":
            return None
        # Inspect ancestors first so a directory junction cannot redirect a read.
        for part in (*reversed(path.parents), path):
            info = part.lstat()
            if (stat.S_ISLNK(info.st_mode) or
                    getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            return None
        with path.open("rb", buffering=0) as stream:
            data = stream.read(MAX_BYTES)
            if os.fstat(stream.fileno()).st_size != len(data):
                return None
        return _decode(data)
    except (OSError, ValueError):
        return None


# Keep quoted arguments intact, including embedded #, braces and semicolons.
# A quoted command is never treated as a definition.
_WORD = re.compile(r"""(?:[^\s#<'"`;{}|()=+]|\+(?!=))+|\+=|.""")
_HERE_END = {q: re.compile(r"^" + q + "@", re.M) for q in "'\""}


def _statements(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    i, line, depth = 0, 1, 0
    words = []
    while i < len(text):
        c = text[i]
        if text.startswith("<#", i):
            depth += 1
            i += 2
        elif depth:
            if text.startswith("#>", i):
                depth -= 1
                i += 2
            else:
                line += c == "\n"
                i += 1
        elif c == "#":
            i = text.find("\n", i)
            if i < 0:
                break
        elif c in "\n;{}|()":
            if words:
                yield start, words
                words = []
            line += c == "\n"
            i += 1
        elif c.isspace():
            i += 1
        elif text.startswith("`\n", i):
            line += 1
            i += 2
        else:
            if not words:
                start = line
            begin = i
            if text.startswith(("@'", '@"'), i):
                end = _HERE_END[text[i + 1]].search(text, i + 2)
                i = end.end() if end else len(text)
            elif c in "'\"":
                i += 1
                while i < len(text):
                    if text.startswith(c * 2, i) or (c == '"' and text[i] == "`"):
                        i += 2
                    elif text[i] == c:
                        i += 1
                        break
                    else:
                        i += 1
            elif c == "`":
                i += 2
            else:
                i = _WORD.match(text, i).end()
            line += text.count("\n", begin, i)
            words.append(text[begin:i].lower())
    if words:
        yield start, words


def _alias_name(args):
    if "-name" in args:
        index = args.index("-name") + 1
        return args[index] if index < len(args) else ""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 1 if args[i] in ("-force", "-passthru", "-verbose") else 2
    return args[i] if i < len(args) else ""


def hints(text, tracked):
    """Yield only line, canonical kind and a tracked token. Discard all values."""
    for line, words in _statements(text):
        if len(words) < 2:
            continue
        head = words[0]
        if head == "$env:path" and words[1] in ("=", "+="):
            yield line, words[1], "$env:Path"
            continue
        if head == "function":
            kind = "function"
            name = re.sub(r"^(global|local|script|private):", "", words[1])
        elif head in ("set-alias", "new-alias"):
            kind = "Set-Alias" if head == "set-alias" else "New-Alias"
            name = _alias_name(words[1:])
        else:
            continue
        if name[:1] in ("'", '"') and name.endswith(name[0]):
            name = name[1:-1]
        if name in tracked:
            yield line, kind, name


def inspect_profiles(env, paths, tracked, warn):
    if paths:
        sources = [(f"profile[{i}]", path) for i, path in enumerate(paths, 1)]
    else:
        home = env.get("USERPROFILE")
        sources = [(folder, Path(home) / "Documents" / folder / "Microsoft.PowerShell_profile.ps1")
                   for folder in ("PowerShell", "WindowsPowerShell") if home]
    checked, skipped = [], []
    for source, path in sources:
        text = _read(path)
        if text is None:
            skipped.append(source)
            continue
        checked.append(source)
        for line, kind, token in hints(text, tracked):
            if token == "$env:Path":
                warn("INFO", "ps_profile_path_edit", source, "May change PATH at startup",
                     f"line {line}: {token} {kind}")
            else:
                warn("WARN", "ps_profile_alias", source, "May shadow a PATH command",
                     f"line {line}: {kind} {token}")
    return {"note": NOTE, "checked": checked, "skipped": skipped}
