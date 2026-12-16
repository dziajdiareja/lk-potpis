"""When a logged-in session ends on its own.

After a login the signing worker keeps the card session open, so the next
batch needs no PIN. That is convenient at the desk and a risk away from it:
anyone at the unlocked Mac could sign with the card left in the reader. So
the session also ends

- when the screen is locked,
- when the Mac has slept (a gap between wall-clock time and monotonic time,
  which on macOS does not run during sleep), and
- after IDLE_MINUTES without signing.

The guard only says when; the window closes the session (MainWindow.logout).

The lock is caught as it happens: macOS announces com.apple.screenIsLocked
(and ...Unlocked) as a distributed notification, which the main run loop
delivers here even while the app is in the background. Polling alone missed
a lock shorter than its interval (card check, 2026-12-11), and macOS may
slow an unseen app's timers further. The poll stays as a backup, and for
sleep and idle time. ctypes, because Qt has no screen-lock signal and
PyObjC is not bundled.
"""

import ctypes
import sys
import time
import weakref

from PySide6.QtCore import QObject, QTimer, Signal

IDLE_MINUTES = 15
SLEEP_GAP = 60          # seconds of wall-clock time unaccounted for by monotonic time
POLL_MS = 5000

REASON_LOCKED = "ekran je zaključan"
REASON_SLEPT = "Mac je bio uspavan"
REASON_IDLE = f"{IDLE_MINUTES} minuta bez potpisivanja"


class _Quartz:
    """CGSessionCopyCurrentDictionary()["CGSSessionScreenIsLocked"], via ctypes."""

    def __init__(self):
        cg = ctypes.cdll.LoadLibrary(
            "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
        cf = ctypes.cdll.LoadLibrary(
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cg.CGSessionCopyCurrentDictionary.restype = ctypes.c_void_p
        cg.CGSessionCopyCurrentDictionary.argtypes = []
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFDictionaryGetValue.restype = ctypes.c_void_p
        cf.CFDictionaryGetValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        cf.CFGetTypeID.restype = ctypes.c_ulong
        cf.CFGetTypeID.argtypes = [ctypes.c_void_p]
        cf.CFBooleanGetTypeID.restype = ctypes.c_ulong
        cf.CFBooleanGetTypeID.argtypes = []
        cf.CFBooleanGetValue.restype = ctypes.c_bool
        cf.CFBooleanGetValue.argtypes = [ctypes.c_void_p]
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        self.cg, self.cf = cg, cf
        self.key = cf.CFStringCreateWithCString(None, b"CGSSessionScreenIsLocked", 0x08000100)

    def locked(self) -> bool:
        d = self.cg.CGSessionCopyCurrentDictionary()
        if not d:
            return False
        try:
            v = self.cf.CFDictionaryGetValue(d, self.key)
            return bool(v) and self.cf.CFGetTypeID(v) == self.cf.CFBooleanGetTypeID() \
                and self.cf.CFBooleanGetValue(v)
        finally:
            self.cf.CFRelease(d)


_quartz = None

LOCK_NOTES = ("com.apple.screenIsLocked", "com.apple.screenIsUnlocked")
_CF = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
_UTF8 = 0x08000100
_DELIVER_IMMEDIATELY = 4      # even while the app is inactive or hidden
_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p)


class _LockNotes:
    """One observer per process for macOS's lock announcements. They arrive
    on the main thread's run loop (Qt's event loop on macOS), and call every
    listener registered with add(); listeners are held weakly."""

    def __init__(self, names=LOCK_NOTES):
        cf = ctypes.cdll.LoadLibrary(_CF)
        cf.CFNotificationCenterGetDistributedCenter.restype = ctypes.c_void_p
        cf.CFNotificationCenterGetDistributedCenter.argtypes = []
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFNotificationCenterAddObserver.restype = None
        cf.CFNotificationCenterAddObserver.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, _CALLBACK, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_long]
        self.cf = cf
        self.center = cf.CFNotificationCenterGetDistributedCenter()
        self._callback = _CALLBACK(self._on_note)   # kept alive: CF holds only the pointer
        self._listeners: list[weakref.WeakMethod] = []
        self._observed: set[str] = set()
        for name in names:
            self.observe(name)

    def name_ref(self, name: str):
        return self.cf.CFStringCreateWithCString(None, name.encode(), _UTF8)

    def observe(self, name: str) -> None:
        if name not in self._observed:
            self.cf.CFNotificationCenterAddObserver(self.center, None, self._callback,
                                                    self.name_ref(name), None,
                                                    _DELIVER_IMMEDIATELY)
            self._observed.add(name)

    def add(self, method) -> None:
        self.remove(method)
        self._listeners.append(weakref.WeakMethod(method))

    def remove(self, method) -> None:
        self._listeners = [r for r in self._listeners if r() is not None and r() != method]

    def _on_note(self, center, observer, name, obj, info):
        for ref in list(self._listeners):
            method = ref()
            if method is None:
                continue
            try:
                method()
            except Exception:       # never let one listener break the others
                pass


_notes = None


def lock_notes():
    """The process's _LockNotes, or None off macOS or if it cannot be set up."""
    global _notes
    if sys.platform != "darwin":
        return None
    if _notes is None:
        try:
            _notes = _LockNotes()
        except Exception:
            return None
    return _notes


def screen_locked() -> bool:
    """True while the macOS screen is locked; False elsewhere or if unknown."""
    global _quartz
    if sys.platform != "darwin":
        return False
    try:
        if _quartz is None:
            _quartz = _Quartz()
        return _quartz.locked()
    except Exception:
        return False


class SessionGuard(QObject):
    """Emits `expired(reason)` once per armed session, when it should end."""

    expired = Signal(str)

    def __init__(self, *, idle_seconds: float = IDLE_MINUTES * 60, poll_ms: int = POLL_MS,
                 clock=time.monotonic, wall=time.time, locked=screen_locked, notes=lock_notes,
                 parent=None):
        super().__init__(parent)
        self.idle_seconds = idle_seconds
        self.clock, self.wall, self.locked = clock, wall, locked
        self.notes = notes()
        self.armed = False
        self.timer = QTimer(self)
        self.timer.setInterval(poll_ms)
        self.timer.timeout.connect(self.check)

    def arm(self) -> None:
        """A session was opened with a PIN: start watching."""
        self.armed = True
        self._mark = (self.clock(), self.wall())
        self.touch()
        self.timer.start()
        if self.notes is not None:
            self.notes.add(self._on_lock_note)

    def disarm(self) -> None:
        self.armed = False
        self.timer.stop()
        if self.notes is not None:
            self.notes.remove(self._on_lock_note)

    def _on_lock_note(self) -> None:
        """macOS announced a lock (or an unlock, should the lock itself have
        been missed): either way the session ends."""
        if self.armed:
            self._expire(REASON_LOCKED)

    def _expire(self, reason: str) -> None:
        self.disarm()
        self.expired.emit(reason)

    def touch(self) -> None:
        """The card was just used: the idle time starts again."""
        self._active = self.clock()

    def check(self) -> None:
        if not self.armed:
            return
        mono, wall = self.clock(), self.wall()
        slept = (wall - self._mark[1]) - (mono - self._mark[0]) > SLEEP_GAP
        self._mark = (mono, wall)
        if slept:
            reason = REASON_SLEPT
        elif self.locked():
            reason = REASON_LOCKED
        elif mono - self._active > self.idle_seconds:
            reason = REASON_IDLE
        else:
            return
        self._expire(reason)
