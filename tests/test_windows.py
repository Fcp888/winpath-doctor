"""Exercise native boundary contracts with a synthetic registry even on Windows."""

import ctypes
import sys
import unittest
from unittest.mock import MagicMock, patch

from winpath_doctor.model import Value
from winpath_doctor.windows import WindowsProvider


class WindowsBoundary(unittest.TestCase):
    def setUp(self):
        self.reg = MagicMock(REG_SZ=1, REG_EXPAND_SZ=2, KEY_QUERY_VALUE=3, KEY_SET_VALUE=4)
        with patch.dict(sys.modules, winreg=self.reg), patch("os.name", "nt"):
            self.provider = WindowsProvider()
        self.key = self.reg.OpenKey.return_value.__enter__.return_value

    def test_missing_value_distinct_from_empty(self):
        self.reg.QueryValueEx.side_effect = [("%ROOT%", 2), (".EXE", 1), ("", 1), FileNotFoundError()]
        snapshot = self.provider.read()
        self.assertEqual(snapshot.machine.PATH, Value("%ROOT%", "REG_EXPAND_SZ"))
        self.assertEqual(snapshot.user.PATH, Value(""))
        self.assertIsNone(snapshot.user.PATHEXT)
        self.assertEqual(self.reg.OpenKey.call_args_list[0].args[0], self.reg.HKEY_LOCAL_MACHINE)
        self.assertEqual(self.reg.OpenKey.call_args_list[1].args[0], self.reg.HKEY_CURRENT_USER)
        self.reg.SetValueEx.assert_not_called()

    def test_unsupported_type_aborts(self):
        self.reg.QueryValueEx.return_value = (42, 4)
        with self.assertRaisesRegex(ValueError, "Unsupported registry type"):
            self.provider.read()

    def test_permission_hint(self):
        self.reg.OpenKey.side_effect = PermissionError()
        with self.assertRaisesRegex(PermissionError, "--scope user"):
            self.provider.preflight({"machine"})
        self.reg.SetValueEx.assert_not_called()

    def test_write_type_and_absence(self):
        self.provider.write("user", "PATH", Value("%ROOT%", "REG_EXPAND_SZ"))
        self.reg.SetValueEx.assert_called_once_with(self.key, "PATH", 0, 2, "%ROOT%")
        self.provider.write("machine", "PATHEXT", None)
        self.reg.DeleteValue.assert_called_once_with(self.key, "PATHEXT")
        with self.assertRaises(ValueError):
            self.provider.write("user", "OTHER", None)

    def test_broadcast_and_timeout(self):
        with patch.object(ctypes, "WinDLL", create=True) as dll:
            send = dll.return_value.SendMessageTimeoutW
            send.return_value = 1
            self.provider.broadcast()
            self.assertEqual(send.call_args.args[:6], (0xFFFF, 0x1A, 0, "Environment", 2, 2000))
            send.return_value = 0
            with self.assertRaisesRegex(OSError, "WM_SETTINGCHANGE"):
                self.provider.broadcast()
