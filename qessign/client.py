"""The app's handle on one worker process.

A reader thread turns the worker's stdout into a queue of events, so the
app can wait with a timeout (a hung module) and can send a cancel while a
batch runs. Another thread drains stderr into a short tail, kept only for
diagnostics; the worker never writes the PIN there.

A worker exit is a normal, expected event ({"ev": "worker_exit"}), not an
exception: the batch policy treats it like a pulled card.
"""

import collections
import os
import queue
import subprocess
import threading

from . import protocol, resources


class WorkerTimeout(Exception):
    pass


class WorkerClient:
    def __init__(self, env: dict | None = None):
        env = dict(os.environ if env is None else env)
        env["PYTHONPATH"] = os.pathsep.join(
            p for p in (str(resources.ROOT), env.get("PYTHONPATH", "")) if p)
        self.proc = subprocess.Popen(
            resources.worker_command(),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", bufsize=1, env=env, cwd=str(resources.ROOT),
            # Its own process group: Ctrl-C in the terminal must reach the
            # app (which cancels between files), never kill a worker mid-file.
            start_new_session=True,
        )
        self.events: "queue.Queue[dict]" = queue.Queue()
        self.stderr_tail = collections.deque(maxlen=200)
        self._readers = [threading.Thread(target=self._read_stdout, daemon=True),
                         threading.Thread(target=self._read_stderr, daemon=True)]
        for t in self._readers:
            t.start()

    def _read_stdout(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self.events.put(protocol.decode(line))
            except ValueError:
                self.stderr_tail.append(f"[unparseable event] {line[:200]}")
        code = self.proc.wait()
        self.events.put({"ev": "worker_exit", "code": code})

    def _read_stderr(self):
        for line in self.proc.stderr:
            self.stderr_tail.append(line.rstrip("\n"))

    def send(self, msg: dict) -> bool:
        """False if the worker is gone (its exit event follows)."""
        try:
            self.proc.stdin.write(protocol.encode(msg))
            self.proc.stdin.flush()
            return True
        except (BrokenPipeError, ValueError, OSError):
            return False

    def next_event(self, timeout: float | None = None) -> dict:
        try:
            return self.events.get(timeout=timeout)
        except queue.Empty:
            raise WorkerTimeout(f"no answer from the signing process within {timeout} s")

    def request(self, msg: dict, until: set, timeout: float | None = None) -> dict:
        """Send one request; return its answer, an error, or the worker's exit."""
        self.send(msg)
        while True:
            ev = self.next_event(timeout)
            if ev["ev"] in until or ev["ev"] in ("error", "worker_exit"):
                return ev

    def close(self, timeout: float = 15) -> None:
        if self.proc.poll() is None:
            self.send({"op": "close"})
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        for t in self._readers:      # both end at EOF once the process is gone
            t.join(timeout=5)
        for stream in (self.proc.stdout, self.proc.stderr):
            stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
