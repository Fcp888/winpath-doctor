"""Render only escaped data. The dashboard needs neither a server nor a CDN."""

import re
from collections import Counter
from html import escape
from pathlib import Path

from .analyze import LENGTH_LIMITS
from .invisible import safe
from .paths import key, persistent

COLORS = {"ERROR": 91, "WARN": 93, "INFO": 96}


def profile_status(info):
    checked = ", ".join(info["checked"]) or "none"
    skipped = ", ".join(info["skipped"]) or "none"
    return f"{info['note']} Checked: {checked}. Skipped: {skipped}."


def chain(hits):
    for number, hit in enumerate(hits, 1):
        label = "first" if number == 1 else "shadowed"
        suffix = "  [possible Store alias]" if hit["alias"] else ""
        yield f"  {number:>2} {label:<8} {hit['source']:<14} {safe(hit['path'])}{suffix}"


def _quote_cmd(name):
    cleaned = safe(name)
    if re.fullmatch(r"[A-Za-z0-9._+-]+", cleaned):
        return cleaned
    return '"' + cleaned.replace('"', '\\"') + '"'


def _which_summary(data):
    cmd = _quote_cmd(data["command"])
    reg = data["registry"]["hits"]
    proc = data["process"]["hits"]
    lines = [""]
    if proc and reg:
        proc_top, reg_top = proc[0], reg[0]
        if key(proc_top["path"]) == key(reg_top["path"]):
            note = " (matches registry)"
        else:
            note = f" (differs from registry winner {safe(reg_top['path'])})"
        alias = " [possible Store alias]" if proc_top["alias"] else ""
        lines.append(f"Result: {safe(proc_top['path'])} wins in this terminal{note}.{alias}")
        if key(proc_top["path"]) != key(reg_top["path"]):
            lines.append("Tip: a virtualenv, shell startup script, or unrefreshed terminal can cause this.")
    elif reg:
        alias = " [possible Store alias]" if reg[0]["alias"] else ""
        lines.append(f"Result: not found in this terminal's PATH; registry has {safe(reg[0]['path'])}.{alias}")
        lines.append("Tip: open a fresh terminal after PATH edits, or check shell startup scripts.")
    elif proc:
        alias = " [possible Store alias]" if proc[0]["alias"] else ""
        lines.append(f"Result: {safe(proc[0]['path'])} wins in this terminal only (not in persistent PATH).{alias}")
    else:
        lines.append(f"Result: no candidates found for {cmd} in either PATH (PATH-only; built-ins/aliases excluded).")
    return lines


def _scan_next_steps(data):
    issues = data["issues"]
    summary = data["summary"]
    first_shadow = next((i["source"] for i in issues if i["code"] == "shadow"), None)
    inv_scopes = {i["source"].split("[", 1)[0] for i in issues if i["code"] == "invisible_char"}
    reg_inv = inv_scopes & {"machine", "user"}
    proc_inv = "process" in inv_scopes
    clean_scopes = {
        i["source"].split("[", 1)[0] for i in issues
        if i["code"] in ("missing", "empty", "duplicate", "quoted")
    } & {"machine", "user"}
    all_scopes = reg_inv | clean_scopes

    if not summary["ERROR"] and not summary["WARN"] and not first_shadow and not proc_inv:
        return ["", "Read-only check: nothing was modified. No errors or warnings found."]

    lines = ["", "Next steps (read-only check; nothing was modified):"]
    if first_shadow:
        lines.append(f"  Compare winner:    winpath-doctor which {_quote_cmd(first_shadow)}")
    if all_scopes:
        scope_arg = f" --scope {next(iter(all_scopes))}" if len(all_scopes) == 1 else ""
        inv_arg = " --strip-invisible" if reg_inv else ""
        quote_note = (
            " (add --strip-quotes to unquote safe paths)"
            if any(i["code"] == "quoted" for i in issues) else ""
        )
        admin_note = "; add --scope user if admin is denied" if all_scopes != {"user"} else ""
        lines.append(f"  Preview cleanup:   winpath-doctor clean{scope_arg}{inv_arg}{quote_note}")
        lines.append(f"  Apply after check: add --apply to that command (auto-backs up first{admin_note})")
        lines.append("  Undo anytime:      winpath-doctor rollback <backup.json>")
    else:
        lines.append("  Review the WARN/ERROR entries above; clean only edits empty, missing, duplicate, quoted, or invisible-char entries.")
    if proc_inv:
        lines.append("  Process-only note: invisible chars in process PATH come from the current shell or parent; registry clean will not remove them.")
    return lines


def terminal(data, color):
    lines = []
    if "summary" in data:
        lines.append("WINPATH DOCTOR   " + "   ".join(f"{n} {k}" for k, n in data["summary"].items()))
        for scope, values in data["registry"].items():
            kinds = [f"{k} {v['type'] if v else 'absent'}" for k, v in values.items()]
            lines.append(f"{scope:<9}" + "   ".join(kinds))
        lines.append("PATHEXT  " + " ".join(data["extensions"]))
        if data["profiles"]:
            lines.append(profile_status(data["profiles"]))
    else:
        for scope in ("registry", "process"):
            group = data[scope]
            lines.append(f"{scope.upper()} PATH    " + " ".join(group["extensions"]))
            lines.extend(chain(group["hits"]) if group["hits"] else ["  No candidates"])
    if data["issues"]:
        lines.append("\nLEVEL  SOURCE            CHECK                 DETAIL")
    for issue in data["issues"]:
        level = issue["level"]
        tag = f"{level:<5}"
        if color:
            tag = f"\033[{COLORS[level]}m{tag}\033[0m"
        message = f"{issue['source']:<16}  {issue['code']:<20}  {issue['message']}  {issue['detail']}"
        lines.append(f"{tag}  {safe(message.rstrip())}")
    for name, hits in data.get("commands", {}).items():
        if len(hits) > 1:
            lines.append("\n" + safe(name))
            lines.extend(chain(hits))
    lines.extend(_scan_next_steps(data) if "summary" in data else _which_summary(data))
    return "\n".join(lines)


def _md(text):
    """Escape untrusted text outside code spans, including GitHub table cells."""
    text = escape(safe(text), quote=False)
    return re.sub(r"([\\|`*_\[\]~])", r"\\\1", text)


def markdown(data):
    counts = " · ".join(f"{n} {level}" for level, n in data["summary"].items())
    lines = [
        "## winpath-doctor scan", "", f"**{counts}** · {len(data['entries'])} PATH entries", "",
        "> Scrub personal paths and internal locations before posting publicly.", "",
        "### Lengths", "",
        "UTF-16 units. Warnings start at 90% of each threshold: "
        + ", ".join(map(str, LENGTH_LIMITS)) + ".", "",
        "| Variable | Units | Bar / threshold | Warnings |",
        "| --- | ---: | --- | --- |",
    ]
    for source, size in data["lengths"].items():
        limit = next((n for n in LENGTH_LIMITS if size <= n), LENGTH_LIMITS[-1])
        filled = min(16, size * 16 // limit)
        bar = "#" * filled + "-" * (16 - filled)
        alerts = ", ".join(str(n) for n in LENGTH_LIMITS if size >= 0.9 * n)
        lines.append(f"| {source} | {size} | `{bar}` / {limit} | {alerts or '—'} |")

    def section(title, rows, note=""):
        lines.extend(["", "### " + title, ""])
        if note:
            lines.extend([note, ""])
        lines.extend(rows[:10] or ["None found."])
        if len(rows) > 10:
            lines.append(f"- {len(rows) - 10} more. See the full scan.")

    conflicts = []
    for name, hits in data["commands"].items():
        if len(hits) > 1:
            first, second = hits[:2]
            extra = f" (+{len(hits) - 2} more)" if len(hits) > 2 else ""
            conflicts.append(f"- **{_md(name)}** — {_md(first['path'])} precedes "
                             f"{_md(second['path'])}{extra}")
    section("PATH shadow conflicts", conflicts)

    invisible, hints, other = [], [], Counter()
    for issue in data["issues"]:
        code = issue["code"]
        if code == "invisible_char":
            invisible.append(f"- {issue['source']} — {issue['message']} · {_md(issue['detail'])}")
        elif code in ("ps_profile_alias", "ps_profile_path_edit"):
            hints.append(f"- {issue['level']} {issue['source']} · `{code}` · {_md(issue['detail'])}")
        elif code != "shadow" and not code.startswith("length_"):
            other[code] += 1
    section("Invisible characters", invisible)
    if data["profiles"]:
        section("PowerShell profile hints", hints, profile_status(data["profiles"]))
    else:
        lines.extend(["", "### PowerShell profile hints", "", "Not checked. Use `--profiles` or `--profile PATH`."])
    if other:
        lines.extend(["", "**Other findings** · " + " · ".join(
            f"`{code}` × {n}" for code, n in other.items()
        )])
    return "\n".join(lines) + "\n"


def export(snapshot, fmt):
    values = dict(zip(("PATH", "PATHEXT"), persistent(snapshot)))
    if any(re.search(r"[\x00-\x1f\x7f]", v) for v in values.values()):
        raise ValueError("Control characters cannot be exported safely")
    if fmt == "ps1":
        # PowerShell also treats typographic quotes as delimiters.
        lines = ["# Process only. Save as UTF-8 with BOM for Windows PowerShell 5.1."]
        for name, value in values.items():
            if any(c in value for c in "\u2018\u2019\u201a\u201b"):
                raise ValueError("PowerShell smart quotes are unsafe to export")
            lines.append(f"$env:{name} = '" + value.replace("'", "''") + "'")
    else:
        lines = ["@rem Process only. Run as a .cmd file, not pasted commands."]
        for name, value in values.items():
            line = f'@set "{name}=' + value.replace("%", "%%") + '"'
            if not value.isascii() or '"' in value or "!" in value or len(line) > 8191:
                raise ValueError("Unsafe CMD encoding, quoting or line length. Use --format ps1.")
            lines.append(line)
    return "\n".join(lines) + "\n"


def dashboard(data):
    def e(text):
        return escape(safe(text))

    counts = "".join(
        f'<button data-filter="{level}"><b>{count}</b> {level}</button>'
        for level, count in data["summary"].items()
    )
    issues = "".join(
        f'<tr data-level="{x["level"]}"><td>{x["level"]}</td><td>{e(x["source"])}</td>'
        f'<td><strong>{e(x["code"])}</strong> {e(x["message"])}<code>{e(x["detail"])}</code></td></tr>'
        for x in data["issues"]
    )
    rows = "".join(
        f'<tr><td>{e(x["scope"])}[{x["index"]}]</td><td>{x["status"]}</td>'
        f'<td><code>{e(x["raw"])}</code>'
        + (f'→ <code>{e(x["path"])}</code>' if x["path"] != x["raw"] else "")
        + "</td></tr>" for x in data["entries"]
    )
    tools = "".join(
        f'<details><summary>{e(name)} · {len(hits)}</summary>'
        + "".join(f"<code>{e(line)}</code>" for line in chain(hits))
        + "</details>" for name, hits in data["commands"].items() if hits
    )
    raw = "".join(
        f"<details><summary>{s}.{name} · {v['type'] if v else 'absent'}</summary>"
        f"<code>{e(v['raw']) if v else ''}</code></details>"
        for s, values in data["registry"].items() for name, v in values.items()
    )
    profiles = f"<p>{e(profile_status(data['profiles']))}</p>" if data["profiles"] else ""
    body = f"""
<header>WINPATH DOCTOR · OFFLINE REPORT</header><h1>Search path health</h1>
<p>Machine → User · {len(data["entries"])} entries · Click a severity to filter findings</p>
{profiles}
<nav><button data-filter="">All</button>{counts}</nav>
<input id="query" type="search" placeholder="Search findings, paths and commands" aria-label="Search">
<h2>Findings <small id="count"></small></h2>
<table><thead><tr><th>Level</th><th>Source</th><th>Diagnostic</th></tr></thead>
<tbody id="issues">{issues}</tbody></table>
<h2>Command order</h2><p>PATH candidates only · {e(" ".join(data["extensions"]))}</p>
<section>{tools}</section>
<h2>Persistent PATH</h2><table><thead><tr><th>Source</th><th>Status</th><th>Raw → effective</th>
</tr></thead><tbody>{rows}</tbody></table>
<h2>Registry values</h2>{raw}
"""
    return Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8").replace(
        "<!--REPORT-->", body
    )
