"""All live registry access is isolated here. Importable on non-Windows hosts."""

import ctypes
import os

from .model import NAMES, SCOPES, PathSnapshot, Scope, Value


class WindowsProvider:
    def __init__(self):
        if os.name != "nt":
            raise OSError(
                "Live registry access requires Windows. Run winpath-doctor on Windows; "
                "on Linux/macOS only offline tests with a synthetic provider are supported."
            )
        import winreg

        self.reg = winreg
        self.keys = {
            "user": (winreg.HKEY_CURRENT_USER, r"Environment"),
            "machine": (
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            ),
        }
        self.types = {winreg.REG_SZ: "REG_SZ", winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ"}

    def _open(self, scope, access):
        try:
            return self.reg.OpenKey(*self.keys[scope], 0, access)
        except PermissionError as exc:
            hint = (
                " Try --scope user (no admin needed) or run PowerShell as Administrator."
                if scope == "machine" else ""
            )
            raise PermissionError(f"Access denied for {scope} environment.{hint}") from exc

    def _scope(self, scope):
        try:
            key = self._open(scope, self.reg.KEY_QUERY_VALUE)
        except FileNotFoundError:
            return Scope()
        values = {}
        with key:
            for name in NAMES:
                try:
                    raw, kind = self.reg.QueryValueEx(key, name)
                except FileNotFoundError:
                    continue
                if kind not in self.types:
                    raise ValueError(f"Unsupported registry type {kind} for {scope} {name}")
                values[name] = Value(raw, self.types[kind])
        return Scope(**values)

    def read(self):
        return PathSnapshot(*(self._scope(s) for s in SCOPES), env=dict(os.environ))

    def preflight(self, scopes):
        for scope in sorted(scopes):
            with self._open(scope, self.reg.KEY_SET_VALUE):
                pass

    def write(self, scope, name, value):
        if name not in NAMES:
            raise ValueError("Unsupported environment name")
        with self._open(scope, self.reg.KEY_SET_VALUE) as key:
            if value is None:
                self.reg.DeleteValue(key, name)
            else:
                self.reg.SetValueEx(key, name, 0, getattr(self.reg, value.type), value.raw)

    def broadcast(self):
        from ctypes import wintypes as w

        send = ctypes.WinDLL("user32", use_last_error=True).SendMessageTimeoutW
        send.argtypes = (
            w.HWND, w.UINT, w.WPARAM, w.LPCWSTR, w.UINT, w.UINT,
            ctypes.POINTER(ctypes.c_size_t),
        )
        send.restype = ctypes.c_ssize_t
        result = ctypes.c_size_t()
        # HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG
        if not send(0xFFFF, 0x001A, 0, "Environment", 2, 2000, ctypes.byref(result)):
            raise OSError("WM_SETTINGCHANGE timed out or failed. Sign out to refresh.")
