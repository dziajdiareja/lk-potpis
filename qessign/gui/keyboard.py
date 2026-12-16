"""Secure keyboard entry while the PIN is typed (macOS).

EnableSecureEventInput stops other processes from reading keystrokes
(event taps: a keylogger the user once gave Input Monitoring, say) until
DisableSecureEventInput. Terminal's "Secure Keyboard Entry" is the same
switch. Qt does not turn it on for password fields (checked 2026-12-11: its
macOS plugin never calls it), so the PIN field does, while it has focus.

The calls must balance: macOS counts them, and secure input left on keeps
other apps' global shortcuts and some input methods from working, system
wide, until this process exits. Each SecureInput enables at most once and
is switched off on focus out, on hide and when the sheet closes.
"""

import ctypes
import sys

from PySide6.QtCore import QEvent, QObject

_CARBON = "/System/Library/Frameworks/Carbon.framework/Carbon"
_carbon = None


def carbon():
    """The three HIToolbox calls, or None off macOS or if they cannot load."""
    global _carbon
    if sys.platform != "darwin":
        return None
    if _carbon is None:
        try:
            lib = ctypes.cdll.LoadLibrary(_CARBON)
            for name in ("EnableSecureEventInput", "DisableSecureEventInput"):
                getattr(lib, name).restype = ctypes.c_int32
                getattr(lib, name).argtypes = []
            lib.IsSecureEventInputEnabled.restype = ctypes.c_bool
            lib.IsSecureEventInputEnabled.argtypes = []
            _carbon = lib
        except (OSError, AttributeError):
            return None
    return _carbon


def secure_input_enabled() -> bool:
    """Is secure input on, by this process or any other?"""
    lib = carbon()
    return bool(lib and lib.IsSecureEventInputEnabled())


class SecureInput(QObject):
    """Event filter for one line edit: secure input on while it has focus."""

    def __init__(self, parent=None, lib=None):
        super().__init__(parent)
        self.lib = lib if lib is not None else carbon()
        self.on = False

    def enable(self) -> None:
        if self.lib is not None and not self.on:
            self.lib.EnableSecureEventInput()
            self.on = True

    def disable(self) -> None:
        if self.on:
            self.lib.DisableSecureEventInput()
            self.on = False

    def eventFilter(self, obj, event):
        t = event.type()
        if t == QEvent.FocusIn:
            self.enable()
        elif t in (QEvent.FocusOut, QEvent.Hide):
            self.disable()
        return False
