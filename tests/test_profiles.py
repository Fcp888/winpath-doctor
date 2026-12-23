"""Offline scan and Markdown tests with synthetic profiles and PATH data."""

import io
import json
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, call, patch

from winpath_doctor.analyze import scan
from winpath_doctor.cli import main
from winpath_doctor.model import EnvProvider, PathSnapshot, Scope, Value
from winpath_doctor.profiles import MAX_BYTES
from winpath_doctor.render import markdown, terminal


class ScanFixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.profile = self.root / "private name.ps1"
        self.snapshot = PathSnapshot(Scope(), Scope(), {"UserProfile": str(self.root)})

    def cli(self, *args, status=0):
        provider = Mock(spec=EnvProvider)
        provider.read.return_value = self.snapshot
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = main(["scan", *map(str, args)], provider=provider)
        self.assertEqual(result, status, err.getvalue())
        self.assertEqual(provider.mock_calls, [call.read()])
        return out.getvalue()

    def default_profile(self, folder):
        path = self.root / "Documents" / folder / "Microsoft.PowerShell_profile.ps1"
        path.parent.mkdir(parents=True)
        path.write_text("Set-Alias python defaultSecret", encoding="utf-8")


class ProfileHints(ScanFixture):
    def test_opt_in_and_both_default_locations(self):
        self.default_profile("PowerShell")
        self.default_profile("WindowsPowerShell")
        with patch("winpath_doctor.profiles._read", side_effect=AssertionError):
            plain = json.loads(self.cli("--json"))
            self.assertIsNone(plain["profiles"])
            self.assertEqual(plain["issues"], [])
        data = json.loads(self.cli("--profiles", "--json"))
        self.assertEqual(data["profiles"]["checked"], ["PowerShell", "WindowsPowerShell"])
        self.assertEqual([i["source"] for i in data["issues"]], data["profiles"]["checked"])
        self.assertEqual(data["summary"], {"WARN": 2, "INFO": 0, "ERROR": 0})

    def test_repeat_overrides_defaults_and_redacts_all_formats(self):
        self.default_profile("PowerShell")
        self.profile.write_text("Set-Alias python targetSecret\nfunction git { bodySecret }",
                                encoding="utf-8")
        second = self.root / "another.ps1"
        second.write_text('$env:PATH += ";valueSecret"', encoding="utf-8")
        args = ("--profiles", "--profile", self.profile, "--profile", second)
        html, md = self.root / "scan.html", self.root / "issue.md"
        raw = self.cli(*args, "--json", "--report", html, "--markdown-out", md)
        data = json.loads(raw)
        self.assertEqual(data["summary"], {"WARN": 2, "INFO": 1, "ERROR": 0})
        self.assertEqual([(i["source"], i["code"], i["detail"]) for i in data["issues"]], [
            ("profile[1]", "ps_profile_alias", "line 1: Set-Alias python"),
            ("profile[1]", "ps_profile_alias", "line 2: function git"),
            ("profile[2]", "ps_profile_path_edit", "line 1: $env:Path +="),
        ])
        for output in (raw, self.cli(*args), html.read_text(encoding="utf-8"),
                       md.read_text(encoding="utf-8")):
            for expected in ("static hint", "conditionals", "dot-sourced", "ps_profile_alias",
                             "ps_profile_path_edit", "line 2: function git"):
                self.assertIn(expected, output)
            for private in ("Secret", "private name", "another.ps1", self.root.name):
                self.assertNotIn(private, output)

    def test_comments_strings_and_line_numbers(self):
        text = """# Set-Alias python hidden
<# Multi-line
function git {} <# nested #>
$env:Path = 'hidden'
#> Set-Alias <# ignored #> python '#literal' # ; function node {}
"quoted ; Set-Alias node fake" ; 'function py {}'
@"
function node {}
$env:Path = 'text'
"@
if ($flag) { function global:Git($args) {} }
<# unfinished
Set-Alias git hidden
"""
        self.profile.write_bytes(text.replace("\n", "\r\n").encode())
        data = scan(self.snapshot, profiles=[self.profile])
        self.assertEqual([i["detail"] for i in data["issues"]],
                         ["line 5: Set-Alias python", "line 11: function git"])

    def test_named_positional_scoped_and_path_operators(self):
        self.profile.write_text("""sEt-ALIAS -Scope Global -Force "PYTHON" anything
New-Alias -Value other -Name 'Node'
function script:g++{}; Function git {}
$ENV:Path='x';$env:PATH+= 'y'
Set-Alias unknown python
function git_helper {}
$env:PathExtra = 'no'
Write-Output $env:PATH
$other = $env:PATH
. ./other.ps1
""", encoding="utf-8")
        data = scan(self.snapshot, profiles=[self.profile])
        self.assertEqual([i["detail"] for i in data["issues"]], [
            "line 1: Set-Alias python", "line 2: New-Alias node", "line 3: function g++",
            "line 3: function git", "line 4: $env:Path =", "line 4: $env:Path +=",
        ])

    def test_encodings(self):
        for codec in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"):
            with self.subTest(codec=codec):
                self.profile.write_bytes("New-Alias git 工具".encode(codec))
                issue, = scan(self.snapshot, profiles=[self.profile])["issues"]
                self.assertEqual(issue["detail"], "line 1: New-Alias git")

    def test_missing_directory_bad_encoding_and_oversize(self):
        bad = self.root / "bad.ps1"
        bad.write_bytes(b"Set-Alias git tool\xff")
        self.profile.write_bytes(b"Set-Alias python secret".ljust(MAX_BYTES, b" "))
        self.assertEqual(len(scan(self.snapshot, profiles=[self.profile])["issues"]), 1)
        with self.profile.open("ab") as file:
            file.write(b"!")
        paths = [self.root / "missing.ps1", self.root, self.profile]
        with patch.object(Path, "open", side_effect=AssertionError):
            data = scan(self.snapshot, profiles=paths)
        self.assertEqual(data["profiles"]["skipped"], ["profile[1]", "profile[2]", "profile[3]"])
        self.assertEqual(data["issues"], [])
        self.assertEqual(scan(self.snapshot, profiles=[bad])["profiles"]["checked"], [])

    def test_unc_mapped_and_device_skipped_even_with_network(self):
        paths = [r"\\server\share\foo.ps1", "//server/share/foo", r"\\?\C:\local.ps1"]
        with patch.object(Path, "lstat", side_effect=AssertionError):
            with patch("winpath_doctor.profiles.drive_kind", side_effect=AssertionError):
                data = scan(self.snapshot, network=True, profiles=paths)
            self.assertEqual(len(data["profiles"]["skipped"]), 3)
            with patch("winpath_doctor.profiles.drive_kind", return_value="network"):
                data = scan(self.snapshot, network=True, profiles=[self.profile])
            self.assertEqual(data["profiles"]["skipped"], ["profile[1]"])

    def test_link_and_parent_reparse_point_never_open(self):
        self.profile.write_text("Set-Alias git private", encoding="utf-8")
        original = Path.lstat
        for link, mode, attrs in [(self.profile, stat.S_IFLNK, 0),
                                  (self.root, stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT)]:
            def metadata(path):
                if path == link:
                    return Mock(st_mode=mode, st_file_attributes=attrs)
                return original(path)

            with patch.object(Path, "lstat", metadata), patch.object(Path, "open", side_effect=AssertionError):
                data = scan(self.snapshot, profiles=[self.profile])
                self.assertEqual(data["profiles"]["skipped"], ["profile[1]"])

    def test_real_symlink_when_supported(self):
        self.profile.write_text("Set-Alias python secret", encoding="utf-8")
        link = self.root / "link.ps1"
        try:
            link.symlink_to(self.profile)
        except OSError:
            return  # Windows may require developer mode. Metadata cases run everywhere.
        self.assertEqual(scan(self.snapshot, profiles=[link])["profiles"]["skipped"], ["profile[1]"])


class Markdown(ScanFixture):
    def test_lengths_counts_escaping_and_controls(self):
        path = "a|``<img>[x](url)\u202e\n" + "😀" * 500
        data = scan(PathSnapshot(Scope(Value(path)), Scope(), {"PATH": path}))
        report = markdown(data)
        self.assertIn(f"{data['summary']['WARN']} WARN", report)
        self.assertIn("1024, 2048, 4096, 32767", report)
        self.assertIn(f"| process.PATH | {len(path) + 500} | `###############-` / 1024 | 1024 |", report)
        self.assertIn(r"a\|\`\`&lt;img&gt;\[x\](url)", report)
        self.assertIn("U+202E", report)
        self.assertNotIn("\u202e", report)
        self.assertIn("U+000A", report)
        self.assertIn("Scrub personal paths", report)
        self.assertIn("Not checked", report)

    def test_shadows_and_extra_tracked_names(self):
        a, b = self.root / "first", self.root / "second"
        for folder in (a, b):
            folder.mkdir()
            (folder / "custom.exe").touch()
        self.profile.write_text("function custom {}", encoding="utf-8")
        path = f"{a};{b}"
        snapshot = PathSnapshot(Scope(Value(path)), Scope(), {"PATH": path})
        self.assertEqual(scan(snapshot, profiles=[self.profile])["issues"], [])
        data = scan(snapshot, all_shadows=True, profiles=[self.profile])
        report = markdown(data)
        self.assertIn("**custom**", report)
        self.assertLess(report.index("first"), report.index("second"))
        self.assertIn("function custom", report)
        self.assertEqual(len(data["commands"]["custom"]), 2)
        self.assertIn("static hint", terminal(data, False))

    def test_new_file_only(self):
        path = self.root / "issue.md"
        self.cli("--markdown-out", path)
        self.assertEqual(path.read_text(encoding="utf-8"), markdown(scan(self.snapshot)))
        path.write_bytes(b"preserve me")
        self.cli("--markdown-out", path, status=2)
        self.assertEqual(path.read_bytes(), b"preserve me")
