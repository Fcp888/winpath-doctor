import contextlib
import io
import json
import os
import shutil
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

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
