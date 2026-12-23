"""Plan changes separately from I/O. Registry writes are not transactional."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from .invisible import is_invisible, safe
from .model import NAMES, SCOPES, EnvProvider, PathSnapshot, Scope, Value
from .paths import REFERENCE, key, probe, split, unquote


def digest(data: dict) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def backup(snapshot: PathSnapshot, path: Path) -> None:
    data = {
        "version": 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": platform.node(),
        **{s: asdict(snapshot.values(s)) for s in SCOPES},
    }
    data["sha256"] = digest(data)
    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())


def _parse_scope(data: dict) -> Scope:
    if not isinstance(data, dict) or set(data) != set(NAMES):
        raise ValueError("Invalid backup scope")
    values = {}
    for name, value in data.items():
        if value is None:
            continue
        if not isinstance(value, dict) or set(value) != {"raw", "type"}:
            raise ValueError("Invalid backup value")
        values[name] = Value(**value)
    return Scope(**values)


def load_backup(path: Path) -> PathSnapshot:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid backup object")
    checksum = data.pop("sha256", None)
    if not isinstance(checksum, str) or not checksum.isascii() or not hmac.compare_digest(
        checksum, digest(data)
    ):
        raise ValueError("Backup SHA-256 checksum mismatch")
    if (set(data) != {"version", "timestamp", "hostname", *SCOPES}
            or type(data["version"]) is not int or data["version"] != 1
            or not all(isinstance(data[k], str) for k in ("hostname", "timestamp"))):
        raise ValueError("Invalid or unsupported backup format")
    return PathSnapshot(*(_parse_scope(data[s]) for s in SCOPES))


def clean(
    snapshot: PathSnapshot, scope="both", strip_quotes=False, strip_invisible=False
) -> PathSnapshot:
    """Keep tokens distinct from literal paths that happen to match today."""
    seen = set()
    target = snapshot
    for s in SCOPES:
        values = snapshot.values(s)
        value = values.PATH
        if value is None:
            continue
        selected = scope in ("both", s)
        kept = []
        tokens = set()
        for raw in split(value.raw):
            if selected and any(map(is_invisible, raw)):
                if not strip_invisible:
                    # A stray control can make a valid directory look missing.
                    kept.append(raw)
                    continue
                raw = "".join(c for c in raw if not is_invisible(c))
            path = unquote(raw)
            if (selected and strip_quotes and ";" not in path and path.strip()
                    and not REFERENCE.search(path)):
                raw = path
            if selected and not raw.strip():
                continue
            if not path or '"' in path or ";" in path or path != path.strip():
                kept.append(raw)
                continue
            if REFERENCE.search(path):
                # A variable may expand to a list, or differ between users.
                if not selected or raw.lower() not in tokens:
                    kept.append(raw)
                tokens.add(raw.lower())
                continue
            # Quoted paths are parser-dependent. Do not drop a working unquoted
            # fallback in another scope just because the spellings look alike.
            canonical = key(raw)
            if selected and canonical in seen:
                continue
            if selected and probe(path) == "missing" and not os.path.lexists(path):
                continue
            seen.add(canonical)
            kept.append(raw)
        if selected:
            new = replace(value, raw=";".join(kept))
            target = replace(target, **{s: replace(values, PATH=new)})
    return target


def skipped_hints(snapshot: PathSnapshot, scope="both", strip_quotes=False, strip_invisible=False) -> list[str]:
    """Explain opt-in clean flags when a dry/no-op run left entries untouched."""
    invisible_scopes, quote_scopes = [], []
    for s in SCOPES:
        if scope not in ("both", s) or (value := snapshot.values(s).PATH) is None:
            continue
        parts = split(value.raw)
        if not strip_invisible and any(any(map(is_invisible, raw)) for raw in parts):
            invisible_scopes.append(s)
        if not strip_quotes and any(
            raw != (p := unquote(raw)) and ";" not in p and p.strip() and not REFERENCE.search(p)
            for raw in parts
        ):
            quote_scopes.append(s)
    hints = []
    if invisible_scopes:
        flag = f"--scope {invisible_scopes[0]} " if len(invisible_scopes) == 1 else ""
        hints.append(
            f"Tip: invisible characters in {', '.join(invisible_scopes)} PATH were left untouched. "
            f"Preview removing them with: winpath-doctor clean {flag}--strip-invisible"
        )
    if quote_scopes:
        flag = f"--scope {quote_scopes[0]} " if len(quote_scopes) == 1 else ""
        hints.append(
            f"Tip: quoted entries in {', '.join(quote_scopes)} PATH were left untouched. "
            f"Preview removing safe quotes with: winpath-doctor clean {flag}--strip-quotes"
        )
    return hints


@dataclass(frozen=True)
class Change:
    scope: str
    name: str
    before: Value | None
    after: Value | None

    def diff(self):
        def describe(value):
            if value is None:
                return "<absent>"
            return f"{value.type} {safe(json.dumps(value.raw, ensure_ascii=False))}"

        return f"{self.scope}.{self.name}\n- {describe(self.before)}\n+ {describe(self.after)}"


def changes(before, after, scope="both") -> list[Change]:
    result = []
    for s in SCOPES:
        if scope not in (s, "both"):
            continue
        for name in NAMES:
            old = getattr(before.values(s), name)
            new = getattr(after.values(s), name)
            if old != new:
                result.append(Change(s, name, old, new))
    return result


def apply(provider: EnvProvider, before: PathSnapshot, plan: list[Change], directory: Path) -> Path:
    if not plan:
        raise ValueError("Empty change plan")
    provider.preflight({c.scope for c in plan})
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ.json")
    backup(before, path)
    if load_backup(path) != before:
        raise OSError("Automatic backup did not verify")
    expected = before
    done = []
    try:
        for c in plan:
            if provider.read() != expected:
                raise OSError("Registry changed since preview. Re-run the command.")
            provider.write(c.scope, c.name, c.after)
            done.append(c)
            values = replace(expected.values(c.scope), **{c.name: c.after})
            expected = replace(expected, **{c.scope: values})
        if provider.read() != expected:
            raise OSError("Registry verification failed")
    except (OSError, ValueError) as exc:
        failures = []
        for c in reversed(done):
            try:
                if getattr(provider.read().values(c.scope), c.name) != c.after:
                    raise OSError("Concurrent edit")
                provider.write(c.scope, c.name, c.before)
            except (OSError, ValueError):
                failures.append(f"{c.scope}.{c.name}")
        note = f" Check manually: {', '.join(failures)}." if failures else ""
        raise OSError(f"{exc}.{note} Recovery snapshot: {path}") from exc
    try:
        provider.broadcast()
    except OSError as exc:
        raise OSError(f"Changes saved. {exc} Recovery snapshot: {path}") from exc
    return path
