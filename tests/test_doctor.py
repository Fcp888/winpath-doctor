import contextlib
import io
import json
import os
import re
import shutil
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from winpath_doctor import __version__
from winpath_doctor.analyze import scan, which
from winpath_doctor.changes import apply, backup, changes, clean, digest, load_backup
from winpath_doctor.cli import main
from winpath_doctor.model import PathSnapshot, Scope, Value
from winpath_doctor.paths import key, persistent, probe, split, units
from winpath_doctor.render import dashboard, export, terminal
from winpath_doctor.windows import WindowsProvider


def expanded(raw):
    return Value(raw, "REG_EXPAND_SZ")


class Fake:
    def __init__(self, snapshot):
        self.snapshot = snapshot
        self.events = []

    def read(self):
        return self.snapshot

    def preflight(self, scopes):
        self.events.append(("preflight", scopes))

    def write(self, scope, name, value):
        self.events.append(("write", scope, name, value))
        values = replace(self.snapshot.values(scope), **{name: value})
        self.snapshot = replace(self.snapshot, **{scope: values})

    def broadcast(self):
        self.events.append(("broadcast",))


class Fixture(unittest.TestCase):
    def setUp(self):
        # Use private per-test fixtures under the checkout, including paths with spaces.
        self.base = Path(__file__).resolve().parent / ("fixture-" + uuid.uuid4().hex)
        self.base.mkdir()
        self.addCleanup(shutil.rmtree, self.base)
        self.a = self.base / "Tools A"
        self.b = self.base / "WindowsApps"
        self.a.mkdir()
        self.b.mkdir()
        self.dead = str(self.base / "missing")
        self.ext = ".CMD;.EXE;.BAT"
        self.env = {"RoOt": str(self.a), "PATH": f"{self.a};{self.b}", "PATHEXT": self.ext}
        self.snap = PathSnapshot(
            Scope(expanded("%ROOT%"), Value(self.ext)), Scope(Value(str(self.b))), self.env
        )
        self.fake = Fake(self.snap)
        self.file = self.base / "snapshot.json"
        self.directory = self.base / "backups"

    def with_user(self, raw):
        return replace(self.snap, user=Scope(Value(raw)))

    def cli(self, *args, status=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(map(str, args)), provider=self.fake, backup_dir=self.directory)
        self.assertEqual(code, status, err.getvalue())
        return err.getvalue() if status == 2 else out.getvalue()

    def codes(self, snapshot):
        return [x["code"] for x in scan(snapshot)["issues"]]


class Analysis(Fixture):
    def test_expansion_and_process_match(self):
        self.assertEqual(self.codes(self.snap), [])
        self.assertEqual(persistent(self.snap), (self.env["PATH"], self.ext))

    def test_literal_known_and_unknown_variables(self):
        s = self.with_user(r"%ROOT%;%NO_SUCH_VARIABLE%\bin")
        self.assertEqual(self.codes(s).count("unresolved"), 1)
        self.assertIn("literal_variable", self.codes(s))
        self.assertNotIn("missing", self.codes(s))
        self.assertEqual(clean(s), s)

    def test_self_reference_and_nested_are_not_recursive(self):
        s = replace(self.snap, user=Scope(expanded("%PATH%;%ROOT%")), env={"ROOT": "%LOOP%"})
        self.assertIn("unresolved", self.codes(s))
        self.assertNotIn("missing", self.codes(s))

    def test_expansion_can_supply_multiple_directories(self):
        s = replace(self.snap, user=Scope(), env={"root": self.env["PATH"]})
        self.assertEqual([e["path"] for e in scan(s)["entries"]], [str(self.a), str(self.b)])

    def test_empty_quoted_missing(self):
        s = self.with_user(f';"{self.a}";;{self.dead};')
        codes = self.codes(s)
        self.assertEqual(codes.count("empty"), 3)
        self.assertEqual(codes.count("missing"), 1)
        self.assertIn("quoted", codes)
        self.assertIn("duplicate", codes)

    def test_semicolon_inside_quotes(self):
        folder = self.base / "a;b"
        folder.mkdir()
        s = self.with_user(f'"{folder}";')
        self.assertEqual(scan(s)["entries"][1]["status"], "ok")
        self.assertEqual(clean(s, strip_quotes=True).user.PATH.raw, f'"{folder}"')
        self.assertEqual(split('a;"b;c";d'), ["a", '"b;c"', "d"])

    def test_unbalanced_quotes_are_reported(self):
        s = self.with_user('"bad;other')
        self.assertIn("malformed", self.codes(s))
        self.assertEqual(clean(s, strip_quotes=True), s)

    def test_case_and_slash_duplicates(self):
        other = str(self.a).swapcase().replace("\\", "/") + "/"
        codes = self.codes(self.with_user(f"{self.a};{other}"))
        self.assertEqual(codes.count("duplicate"), 2)
        self.assertNotEqual(key("C:"), key("C:\\"))
        self.assertEqual(key("C:/Tools/"), key("c:\\tools\\"))

    def test_directory_collisions(self):
        (self.a / "python").mkdir()
        (self.b / "node.exe").mkdir()
        (self.b / "custom.exe").mkdir()
        self.assertEqual(self.codes(self.snap).count("directory_collision"), 3)
        self.assertFalse(which(self.snap, "python")["registry"]["hits"])

    def test_file_as_folder(self):
        item = self.a / "file"
        item.touch()
        s = self.with_user(str(item))
        self.assertIn("not_dir", self.codes(s))
        self.assertEqual(s, clean(s))

    def test_network_and_relative_are_skipped(self):
        for folder, status in [(r"\\server\share", "network"), (r".\bin", "relative"),
                               (r"\\.\device", "device"), (r"\/host/share", "network")]:
            with patch("winpath_doctor.paths.os.stat", side_effect=AssertionError):
                self.assertEqual(probe(folder), status)

    def test_drift_membership_and_order(self):
        self.assertIn("registry_only", self.codes(self.with_user(self.dead)))
        self.assertIn("process_only", self.codes(self.with_user(self.dead)))
        s = replace(self.snap, env={**self.env, "PATH": f"{self.b};{self.a}", "PATHEXT": ".bat"})
        self.assertEqual(self.codes(s), ["order_drift", "pathext_drift"])

    def test_limits_count_utf16_units(self):
        self.assertEqual(units("中😀"), 3)
        for size in (1024, 2048, 4096, 32767):
            s = replace(self.snap, env={**self.env, "PATH": "x" * (size - 10)})
            self.assertIn(f"length_{size}", self.codes(s))

    def test_empty_vs_missing(self):
        self.assertFalse(scan(PathSnapshot(Scope(), Scope()))["entries"])
        self.assertIn("empty", self.codes(self.with_user("")))

    def test_bad_pathext(self):
        s = replace(self.snap, user=Scope(None, Value("bad;.CMD;.cmd;")))
        self.assertIn("invalid_pathext", self.codes(s))
        self.assertIn("no_exe", self.codes(s))


class InvisibleCharacters(Fixture):
    def findings(self, snapshot):
        return [i for i in scan(snapshot)["issues"] if i["code"] == "invisible_char"]

    def test_control_ranges_at_start_middle_and_end(self):
        points = [
            *range(0x202A, 0x202F), *range(0x2066, 0x206A), *range(0x200B, 0x2010),
            0xFEFF, 0x2060, 0x061C, 0x00AD, 0x001B, 0x009B, 0xE0001,
        ]
        for index, point in enumerate(points):
            with self.subTest(point=hex(point)):
                char = chr(point)
                pos = (0, 3, 5)[index % 3]
                raw = "tools"[:pos] + char + "tools"[pos:]
                snapshot = self.with_user(raw)
                issue, = self.findings(snapshot)
                self.assertEqual((issue["level"], issue["source"]), ("WARN", "user[1]"))
                self.assertIn(f"U+{point:04X}", issue["message"])
                self.assertNotIn(char, issue["detail"])
                cleaned = clean(snapshot, strip_invisible=True)
                self.assertEqual(cleaned.user.PATH, Value("tools"))
                diff = changes(snapshot, cleaned)[0].diff()
                self.assertNotIn(char, diff)
                self.assertEqual(json.loads(diff.splitlines()[1].removeprefix("- REG_SZ ")), raw)

    def test_jdk_path_safe_in_text_json_and_html(self):
        jdk = "\u202a" + r"D:\Software\jdk25\bin"
        raw = jdk + ";<img>\u202e\u200b\u202e\ufeff"
        self.fake = Fake(PathSnapshot(Scope(Value(raw)), Scope(), {"PATH": raw}))
        report = self.base / "scan.html"
        text = self.cli("scan", "--no-color")
        encoded = self.cli("scan", "--json", "--report", report)
        html = report.read_text(encoding="utf-8")
        for output in (text, encoded, html):
            self.assertIn("invisible_char", output)
            for point in ("202A", "202E", "200B", "FEFF"):
                self.assertIn("U+" + point, output)
                self.assertNotIn(chr(int(point, 16)), output)
        self.assertNotIn("<img>", html)
        self.assertIn("&lt;img&gt;", html)
        visible = r"\u202aD:\Software\jdk25\bin"
        self.assertIn(visible, text)
        self.assertIn(visible, html)
        data = json.loads(encoded)
        self.assertEqual(data["registry"]["machine"]["PATH"]["raw"], raw)
        first, second = [i for i in data["issues"] if i["code"] == "invisible_char"]
        self.assertEqual(first["source"], "machine[1]")
        self.assertEqual(first["detail"], visible)
        self.assertIn("U+202E, U+200B, U+FEFF", second["message"])
        self.assertEqual(second["message"].count("U+202E"), 1)
        self.assertFalse(self.fake.events)

    def test_variables_and_process_only_controls(self):
        snapshot = PathSnapshot(Scope(expanded("%TOOLS%")), Scope(expanded("\ufeff%LIST%")),
                                {"TOOLS": "a;b\u200b", "LIST": "c;d", "PATH": "a;b\u200b;z\u2066"})
        issues = self.findings(snapshot)
        self.assertEqual([i["source"] for i in issues], ["machine[1]", "user[1]", "process[3]"])
        self.assertIn("expanded PATH", issues[0]["message"])
        self.assertIn("U+2066", issues[2]["message"])
        self.assertEqual(clean(snapshot, strip_invisible=True).machine, snapshot.machine)
        self.fake = Fake(snapshot)
        trace = self.cli("which", "absent", "--no-color", status=1)
        self.assertIn("U+200B", trace)
        self.assertNotIn("\u200b", trace)

    def test_preserve_printable_unicode_and_literal_escapes(self):
        raw = "中文 文件夹\\cafe\u0301\\עברי\\☀\ufe0f\\😀\u00a0bin" + r"\u202a"
        snapshot = self.with_user(raw)
        self.assertEqual(self.findings(snapshot), [])
        self.assertEqual(clean(snapshot, strip_invisible=True), snapshot)
        self.assertEqual(clean(self.with_user(raw + "\ufeff"), strip_invisible=True), snapshot)

    def test_default_clean_protects_apparently_missing_directory(self):
        raw = str(self.b) + "\u200b"
        self.fake = Fake(self.with_user(raw))
        self.assertIn("No changes", self.cli("clean", "--apply"))
        self.assertFalse(self.fake.events)
        self.assertEqual(self.fake.snapshot.user.PATH.raw, raw)
        self.assertEqual(clean(self.fake.snapshot, strip_invisible=True), self.snap)

    def test_strip_before_quote_handling_and_deduplication(self):
        snapshot = self.with_user(f'\u202a"{self.b}";{self.b};"one;\u2066two";\ufeff')
        result = clean(snapshot, strip_quotes=True, strip_invisible=True)
        self.assertEqual(result.user.PATH.raw, f'{self.b};"one;two"')
        self.assertEqual(clean(result, strip_quotes=True, strip_invisible=True), result)

    def test_scoped_dry_run_apply_and_exact_rollback(self):
        original = PathSnapshot(
            Scope(Value("machine\u200f")),
            Scope(expanded('\u202a"%ROOT%\\工\u200b具";a\u2069b;\ufeff;'), Value(".EXE")),
            self.env,
        )
        self.fake = Fake(original)
        args = ("clean", "--strip-invisible", "--scope", "user")
        preview = self.cli(*args)
        self.assertEqual(preview, self.cli(*args, "--dry-run"))
        self.assertIn("Dry run", preview)
        self.assertIn(r"\u202a", preview)
        self.assertNotIn("\u202a", preview)
        self.assertIn("工具", preview)
        self.assertFalse(self.fake.events)
        self.assertFalse(self.directory.exists())
        self.assertEqual(self.fake.snapshot, original)

        self.cli(*args, "--apply")
        expected = replace(original, user=Scope(expanded(r'"%ROOT%\工具";ab'), Value(".EXE")))
        self.assertEqual(self.fake.snapshot, expected)
        self.assertEqual(self.fake.events, [
            ("preflight", {"user"}), ("write", "user", "PATH", expected.user.PATH), ("broadcast",),
        ])
        saved, = self.directory.glob("*.json")
        self.assertEqual(load_backup(saved), original)
        self.assertIn("Dry run", self.cli("rollback", saved))
        self.assertEqual(self.fake.snapshot, expected)
        restored = self.cli("rollback", saved, "--apply")
        self.assertNotIn("\u2069", restored)
        self.assertEqual(self.fake.snapshot, original)


class Lookup(Fixture):
    def setUp(self):
        super().setUp()
        (self.a / "python.exe").write_bytes(b"fake")
        (self.a / "Python.CmD").touch()
        (self.b / "PYTHON.CMD").write_bytes(b"fake")
        (self.b / "python.exe").touch()

    def test_pathext_and_scope_order_and_alias(self):
        hits = which(self.snap, "PyThOn")["registry"]["hits"]
        self.assertEqual([Path(h["path"]).name for h in hits],
                         ["Python.CmD", "python.exe", "PYTHON.CMD", "python.exe"])
        self.assertEqual([h["alias"] for h in hits], [False, False, False, True])
        self.assertEqual(scan(self.snap)["commands"]["python"], hits)
        self.assertIn("shadow", self.codes(self.snap))
        self.assertIn("store_alias", self.codes(self.snap))

    def test_process_order_is_independent(self):
        s = replace(self.snap, env={**self.env, "PATH": f"{self.b};{self.a}", "PATHEXT": ".exe"})
        data = which(s, "python")
        self.assertTrue(data["process"]["hits"][0]["alias"])
        self.assertEqual(len(data["process"]["hits"]), 2)
        self.assertEqual(len(data["registry"]["hits"]), 4)

    def test_exact_extension(self):
        self.assertEqual(len(which(self.snap, "python.exe")["registry"]["hits"]), 2)
        s = replace(self.snap, user=replace(self.snap.user, PATHEXT=Value(".CMD")))
        self.assertEqual(len(which(s, "python.exe")["registry"]["hits"]), 2)

    def test_user_overrides_machine_pathext(self):
        s = replace(self.snap, user=replace(self.snap.user, PATHEXT=Value(".EXE")))
        self.assertEqual(scan(s)["extensions"], [".exe"])

    def test_duplicate_directory_does_not_shadow_itself(self):
        result = which(self.with_user(str(self.a)), "python")
        self.assertEqual(len(result["registry"]["hits"]), 2)

    def test_all_shadows(self):
        for folder in (self.a, self.b):
            (folder / "another.tool.exe").touch()
        self.assertNotIn("another.tool", scan(self.snap)["commands"])
        self.assertEqual(len(scan(self.snap, all_shadows=True)["commands"]["another.tool"]), 2)

    def test_command_validation(self):
        for name in ("", "../python", r"C:\python", "py*"):
            with self.assertRaises(ValueError):
                which(self.snap, name)


class Safety(Fixture):
    def setUp(self):
        super().setUp()
        self.dirty = PathSnapshot(
            Scope(expanded(f"{self.a};;%ROOT%;{self.dead}"), Value(self.ext)),
            Scope(Value(f'{str(self.a).upper()}/;"{self.b}";{self.b};{self.b};')),
            self.env,
        )
        self.fake = Fake(self.dirty)

    def test_plan_both_and_keep_types(self):
        target = clean(self.dirty)
        self.assertEqual(target.machine.PATH, expanded(f"{self.a};%ROOT%"))
        self.assertEqual(target.user.PATH, Value(f'"{self.b}";{self.b}'))
        self.assertEqual(target.machine.PATHEXT, self.dirty.machine.PATHEXT)
        self.assertEqual(clean(target), target)

    def test_scope_user_cross_scope_duplicate(self):
        target = clean(self.dirty, "user", True)
        self.assertEqual(target.machine, self.dirty.machine)
        self.assertEqual(target.user.PATH, Value(str(self.b)))

    def test_dynamic_entries_keep_distinct_meanings(self):
        root = "%ROOT%;%root%"
        s = replace(self.snap, user=Scope(expanded(f'{root};{self.a};"%ROOT%"')))
        self.assertEqual(clean(s, strip_quotes=True).user.PATH,
                         expanded(f'%ROOT%;{self.a};"%ROOT%"'))

    def test_machine_only(self):
        target = clean(self.dirty, "machine")
        self.assertEqual(target.user, self.dirty.user)

    def test_unavailable_paths_preserved(self):
        s = self.with_user(r"\\host\offline;.\bin;%MISSING%")
        self.assertEqual(clean(s), s)
        with patch("winpath_doctor.paths.os.stat", side_effect=PermissionError):
            self.assertEqual(clean(self.snap), self.snap)

    def test_dry_runs_never_write(self):
        backup(self.snap, self.file)
        for args in [("clean",), ("clean", "--dry-run"), ("rollback", self.file)]:
            self.assertIn("Dry run", self.cli(*args))
        self.assertFalse(self.fake.events)
        self.assertFalse(self.directory.exists())

    def test_reject_abbreviated_apply(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.cli("clean", "--app")
        self.assertFalse(self.fake.events)

    def test_roundtrip_cli(self):
        self.cli("backup", "-o", self.file)
        self.assertEqual(load_backup(self.file), self.dirty)
        self.assertNotIn("env", json.loads(self.file.read_text()))
        self.cli("clean", "--apply", "--strip-quotes")
        self.assertEqual(self.fake.snapshot, clean(self.dirty, strip_quotes=True))
        self.assertEqual(load_backup(next(self.directory.glob("*.json"))), self.dirty)
        self.assertEqual(self.fake.events[-1], ("broadcast",))
        self.cli("rollback", self.file, "--apply")
        self.assertEqual(self.fake.snapshot, self.dirty)
        self.assertEqual(len(list(self.directory.glob("*.json"))), 2)

    def test_restore_deleted_missing_and_type_only(self):
        target = PathSnapshot(Scope(Value(self.dirty.machine.PATH.raw), None),
                              Scope(None, expanded("")))
        backup(target, self.file)
        diff = self.cli("rollback", self.file, "--apply")
        self.assertIn("- REG_EXPAND_SZ", diff)
        self.assertIn("+ <absent>", diff)
        self.assertEqual(self.fake.snapshot, target)

    def test_corruption_blocks_writes(self):
        backup(self.snap, self.file)
        data = json.loads(self.file.read_text())
        data["user"]["PATH"]["raw"] = "tampered"
        self.file.write_text(json.dumps(data))
        self.assertIn("checksum", self.cli("rollback", self.file, "--apply", status=2))
        self.assertFalse(self.fake.events)

    def test_invalid_type_despite_valid_checksum(self):
        backup(self.snap, self.file)
        data = json.loads(self.file.read_text())
        del data["sha256"]
        data["machine"]["PATH"]["type"] = "REG_DWORD"
        data["sha256"] = digest(data)
        self.file.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            load_backup(self.file)

    def test_no_overwrite(self):
        backup(self.snap, self.file)
        with self.assertRaises(FileExistsError):
            backup(self.dirty, self.file)

    def test_noop(self):
        self.fake = Fake(self.snap)
        self.assertIn("No changes", self.cli("clean", "--apply"))
        self.assertFalse(self.fake.events)

    def test_preflight_fails_before_any_writes(self):
        self.fake.preflight = lambda scopes: self.fail_if_machine(scopes)
        self.assertIn("scope user", self.cli("clean", "--apply", status=2))
        self.assertFalse(self.fake.events)
        self.cli("clean", "--scope", "user", "--apply")
        self.assertEqual(self.fake.snapshot.machine, self.dirty.machine)

    @staticmethod
    def fail_if_machine(scopes):
        if "machine" in scopes:
            raise PermissionError("use --scope user")

    def test_backup_failure_blocks_writes(self):
        with patch("winpath_doctor.changes.backup", side_effect=OSError("disk full")):
            self.assertIn("disk full", self.cli("clean", "--apply", status=2))
        self.assertEqual(self.fake.snapshot, self.dirty)
        self.assertEqual(len(self.fake.events), 1)

    def test_concurrent_edit_blocks_writes(self):
        plan = changes(self.dirty, clean(self.dirty))
        self.fake.snapshot = self.snap
        with self.assertRaisesRegex(OSError, "changed"):
            apply(self.fake, self.dirty, plan, self.directory)
        self.assertEqual(self.fake.snapshot, self.snap)

    def test_partial_failure_compensates(self):
        original = self.fake.write

        def flaky(scope, name, value):
            if scope == "user":
                raise OSError("denied")
            original(scope, name, value)

        self.fake.write = flaky
        self.assertIn("Recovery snapshot", self.cli("clean", "--apply", status=2))
        self.assertEqual(self.fake.snapshot, self.dirty)
        self.assertEqual(len(self.fake.events), 3)

    def test_broadcast_failure_discloses_saved_changes(self):
        with patch.object(self.fake, "broadcast", side_effect=OSError("timeout")):
            self.assertIn("Changes saved", self.cli("clean", "--apply", status=2))
        self.assertEqual(self.fake.snapshot, clean(self.dirty))


class Output(Fixture):
    def test_json_and_html(self):
        report = self.base / "report.html"
        data = json.loads(self.cli("scan", "--json", "--report", report))
        self.assertEqual(data["summary"]["ERROR"], 0)
        self.assertNotIn("env", data)
        html = report.read_text(encoding="utf-8")
        self.assertIn("data-filter", html)
        self.assertIn("Search path health", html)
        self.assertNotIn("<!--REPORT-->", html)

    def test_html_and_ansi_untrusted_paths(self):
        payload = "</script><img src=x onerror=alert(1)>\x1b[31m"
        data = scan(self.with_user(payload))
        self.assertNotIn("<img", dashboard(data))
        self.assertIn("&lt;img", dashboard(data))
        self.assertNotIn("\x1b", terminal(data, False))
        self.assertIn("\x1b", terminal(data, True))
        self.assertNotIn("\x1b", self.cli("scan", "--no-color"))

    def test_cli_which(self):
        self.assertIn("No candidates", self.cli("which", "none", status=1))
        (self.a / "node.exe").touch()
        self.assertEqual(len(json.loads(self.cli("which", "node", "--json"))["registry"]["hits"]), 1)

    def test_scripts(self):
        s = self.with_user(r"C:\O'Brien\%x%&Tools")
        s = replace(s, env={**s.env, "RoOt": r"C:\Tools A"})
        self.assertIn("O''Brien", export(s, "ps1"))
        self.assertIn('%%x%%&Tools"', export(s, "cmd"))
        output = self.base / "out.ps1"
        self.cli("export", "--format", "ps1", "-o", output)
        self.assertTrue(output.read_bytes().startswith(b"\xef\xbb\xbf"))
        self.assertFalse(self.fake.events)

    def test_unsafe_scripts_rejected(self):
        for text in ('"a"&calc', "a!", "中文", "x\nset", "x" * 8200):
            with self.assertRaises(ValueError):
                export(self.with_user(text), "cmd")
        for text in ("x\nbreak", "x\u2019"):
            with self.assertRaises(ValueError):
                export(self.with_user(text), "ps1")

    @unittest.skipIf(os.name == "nt", "non-Windows guard only")
    def test_non_windows_guard(self):
        with self.assertRaisesRegex(OSError, "Windows"):
            WindowsProvider()

    def test_version_matches_pyproject_and_help_examples(self):
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(__version__, match.group(1))
        for flag in ("-V", "--version"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
                main([flag], provider=self.fake)
            self.assertEqual(ctx.exception.code, 0)
            self.assertEqual(out.getvalue().strip(), f"winpath-doctor {__version__}")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            main(["--help"], provider=self.fake)
        self.assertEqual(ctx.exception.code, 0)
        help_text = out.getvalue()
        for snippet in ("winpath-doctor scan", "winpath-doctor which python",
                        "winpath-doctor clean", "winpath-doctor rollback"):
            self.assertIn(snippet, help_text)

    def test_friendly_cli_errors(self):
        missing = self.base / "does-not-exist.json"
        err = self.cli("rollback", missing, status=2)
        self.assertIn("Backup file not found", err)
        self.assertIn("backup -o", err)
        bad_json = self.base / "broken.json"
        bad_json.write_text("{not json", encoding="utf-8")
        self.assertIn("not valid JSON", self.cli("rollback", bad_json, status=2))
        bad_utf8 = self.base / "binary.json"
        bad_utf8.write_bytes(b"\xff\xfe\x00")
        self.assertIn("not valid UTF-8", self.cli("rollback", bad_utf8, status=2))
        existing = self.base / "exists.json"
        existing.write_text("keep", encoding="utf-8")
        self.assertIn("refusing to overwrite", self.cli("backup", "-o", existing, status=2))
        self.assertIn("refusing to overwrite", self.cli("scan", "--report", existing, status=2))
        missing_parent = self.base / "no-such-dir" / "out.html"
        self.assertIn("parent folder", self.cli("scan", "--report", missing_parent, status=2))
        with patch("winpath_doctor.cli.backup", side_effect=PermissionError("denied")):
            self.assertIn("Check permissions", self.cli("backup", "-o", self.file, status=2))

    def test_scan_and_which_next_steps_and_noop_hints(self):
        clean_out = self.cli("scan", "--no-color")
        self.assertIn("Read-only check: nothing was modified. No errors or warnings found.", clean_out)
        (self.a / "python.exe").write_bytes(b"fake")
        (self.b / "python.exe").touch()
        dirty = replace(self.snap, user=Scope(Value(f"\u202a{self.b};{self.b};{self.dead}")))
        self.fake = Fake(dirty)
        report = self.cli("scan", "--no-color")
        for snippet in ("read-only check; nothing was modified", "winpath-doctor which python",
                        "winpath-doctor clean --scope user --strip-invisible",
                        "add --apply", "winpath-doctor rollback <backup.json>"):
            self.assertIn(snippet, report)
        # JSON stdout remains pure and free of console footer text.
        parsed = json.loads(self.cli("scan", "--json"))
        self.assertIn("summary", parsed)
        # Process-only drift summary in which.
        s = replace(self.snap, env={**self.env, "PATH": f"{self.b};{self.a}"})
        self.fake = Fake(s)
        which_out = self.cli("which", "python", "--no-color")
        self.assertIn("wins in this terminal", which_out)
        self.assertIn("differs from registry winner", which_out)
        self.assertIn("Store alias", which_out)
        # Default clean explains untouched invisible chars and safe quotes.
        self.fake = Fake(self.with_user(f'\u202a{self.b};"{self.a}"'))
        noop_out = self.cli("clean")
        self.assertIn("No changes.", noop_out)
        self.assertIn("--strip-invisible", noop_out)
        self.assertIn("--strip-quotes", noop_out)
