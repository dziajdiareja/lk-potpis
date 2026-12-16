"""Background work for the window. Nothing here blocks the UI thread.

- DeviceScan: one detect() pass (each module probed in a throwaway worker).
- PreflightQueue: files are checked one at a time on a background thread
  as they are added.
- SessionController: owns the SigningSession on its own QThread. The window
  talks to it only through signals, so a slow card, a login or a whole
  batch never freezes the window. Cancel goes straight to the session (it
  only writes one line to the worker), so it works while a batch runs.
"""

import queue
import threading

from PySide6.QtCore import QObject, QThread, Signal, Slot

from .. import batch, devices, preflight


class DeviceScan(QThread):
    found = Signal(object, object)      # [devices.Device], [str notes]

    def __init__(self, provider=None, parent=None):
        super().__init__(parent)
        self._provider = provider or devices.detect

    def run(self):
        try:
            found, notes = self._provider()
        except Exception as e:          # never let a scan take the app down
            found, notes = [], [f"{type(e).__name__}: {e}"]
        self.found.emit(found, notes)


class PreflightQueue(QObject):
    """check() for each added file, in order, on one background thread."""

    report = Signal(int, object)        # row id, preflight.Report

    def __init__(self, trust=None, parent=None):
        super().__init__(parent)
        self._trust = trust
        self._queue: "queue.Queue[tuple[int, str] | None]" = queue.Queue()
        self._thread = threading.Thread(target=self._run, name="preflight", daemon=True)
        self._thread.start()

    def add(self, row_id: int, path) -> None:
        self._queue.put((row_id, str(path)))

    def stop(self) -> None:
        self._queue.put(None)

    def _run(self):
        while True:
            item = self._queue.get()
            if item is None:
                return
            row_id, path = item
            self.report.emit(row_id, preflight.check(path, self._trust))


class SessionController(QObject):
    """The signing session, one device at a time, on its own thread."""

    opened = Signal(object)             # the worker's "opened" event (dict)
    openFailed = Signal(str, str)       # code, message
    loggedIn = Signal(object)
    loginFailed = Signal(str, str, str)  # code, message, pin_state after
    jobEvent = Signal(object, str)      # batch.Job, kind
    batchDone = Signal(object)          # summarize() + session_alive (dict)
    closed = Signal()

    def __init__(self, chain_dir=None, env=None, audit_path=None):
        super().__init__()
        self._chain_dir, self._env, self._audit_path = chain_dir, env, audit_path
        self._session: batch.SigningSession | None = None
        self._lock = threading.Lock()

    # Called from the UI thread. Writing one line to the worker is safe
    # while the controller thread waits for events.
    def cancel(self) -> None:
        with self._lock:
            session = self._session
        if session is not None:
            session.cancel()

    def _close_session(self):
        with self._lock:
            session, self._session = self._session, None
        if session is not None:
            try:
                session.close()
            except Exception:
                pass

    @Slot(str)
    def open(self, module: str):
        self._close_session()
        session = batch.SigningSession(module, chain_dir=self._chain_dir, env=self._env,
                                       audit_path=self._audit_path)
        try:
            ev = session.open()
        except batch.SessionError as e:
            session.close()
            self.openFailed.emit(e.code, str(e))
            return
        except Exception as e:
            session.close()
            self.openFailed.emit("internal", f"{type(e).__name__}: {e}")
            return
        with self._lock:
            self._session = session
        self.opened.emit(ev)

    @Slot(str, bool)
    def login(self, pin: str, confirm_final_try: bool):
        session = self._session
        if session is None:
            self.loginFailed.emit("not_open", "Uređaj nije otvoren.", "")
            return
        try:
            ev = session.login(pin, confirm_final_try=confirm_final_try)
        except batch.SessionError as e:
            self.loginFailed.emit(e.code, str(e), e.event.get("pin_state") or "")
            if e.code == "worker_exit":
                self._close_session()
            return
        finally:
            del pin
        self.loggedIn.emit(ev)

    @Slot(object, object, object)
    def sign(self, jobs: list, meta: dict, font):
        session = self._session
        if session is None:
            for j in jobs:
                j.status, j.error = batch.NOT_ATTEMPTED, "uređaj nije otvoren"
            self.batchDone.emit({**batch.summarize(jobs, "uređaj nije otvoren"), "session_alive": False})
            return
        try:
            result = session.sign(jobs, meta=meta, font=font,
                                  on_event=lambda kind, job: self.jobEvent.emit(job, kind))
        except Exception as e:     # e.g. the output folder vanished: never leave the window busy
            for j in jobs:
                if j.status == batch.PENDING:
                    j.status, j.error = batch.NOT_ATTEMPTED, f"{type(e).__name__}: {e}"
            result = batch.summarize(jobs, f"{type(e).__name__}: {e}")
        # Any stop other than a cancel leaves a session that cannot be
        # trusted: close it. The next batch opens the device again (new PIN).
        alive = result["stop_reason"] in (None, "cancelled")
        if not alive:
            self._close_session()
        self.batchDone.emit({**result, "session_alive": alive})

    @Slot()
    def close(self):
        self._close_session()
        self.closed.emit()


def start_controller(chain_dir=None, env=None, audit_path=None):
    """(controller, thread): the controller living on its own QThread."""
    thread = QThread()
    thread.setObjectName("signing-session")
    controller = SessionController(chain_dir, env, audit_path)
    controller.moveToThread(thread)
    thread.start()
    return controller, thread
