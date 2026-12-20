"""A signing batch, from the app's side.

- Never sign in place: output is <name>_potpisan.pdf next to the input, or
  in one chosen folder.
- The worker writes a hidden temp file in the destination folder; only a
  finished, fsynced file is moved into place. Without overwrite that is a
  hard link, which fails instead of replacing an existing file. A pulled
  card or a crash leaves no truncated PDF that looks real.
- Collisions are settled once per batch: overwrite, rename (_2, _3, ...)
  or skip.
- Files preflight refuses are "blocked" before any PIN and never sent to
  the worker; the audit log records why.
- Per-file errors continue. Session-level errors (card pulled, session
  dead, worker crashed) stop the batch: the current file is "failed",
  everything after it "not attempted".
"""

import errno
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import audit, resources, stamp
from .client import WorkerClient, WorkerTimeout

PENDING, SIGNED, FAILED, NOT_ATTEMPTED, SKIPPED, BLOCKED = (
    "pending", "signed", "failed", "not_attempted", "skipped", "blocked")


class SessionError(Exception):
    """The worker refused or failed an open/login. `code` is stable."""

    def __init__(self, code: str, message: str, event: dict | None = None):
        super().__init__(message)
        self.code = code
        self.event = event or {}


@dataclass
class Job:
    id: int
    src: Path
    out: Path | None
    status: str = PENDING
    error: str | None = None
    kind: str | None = None          # "file" or "session" when failed
    sha256: str | None = None
    certs_embedded: int | None = None
    stamp: dict | None = None        # {"page": 0-based, "box": [x1, y1, x2, y2]}
    stamp_dropped: bool = False      # signed invisibly: the document is certified
    overwrite: bool = False
    expect: str | None = None        # sha256 the file had when it was checked
    tmp: Path | None = field(default=None, repr=False)


# --------------------------------------------------------------------------
# planning
# --------------------------------------------------------------------------
def expand_inputs(paths, suffix: str = resources.DEFAULT_SUFFIX,
                  skipped: list | None = None) -> list[Path]:
    """Files as given; folders as their *.pdf files (not recursive),
    skipping files that are already our output (name ends in the suffix).
    Those skipped are appended to `skipped`, if given, so they can be named."""
    out, seen = [], set()
    for p in map(Path, paths):
        if p.is_dir():
            pdfs = sorted(c for c in p.iterdir()
                          if c.is_file() and c.suffix.lower() == ".pdf" and not c.name.startswith("."))
            candidates = [c for c in pdfs if not c.stem.endswith(suffix)]
            if skipped is not None:
                skipped.extend(c for c in pdfs if c.stem.endswith(suffix))
        else:
            candidates = [p]
        for c in candidates:
            key = c.resolve()
            if key not in seen:
                seen.add(key)
                out.append(c)
    return out


def output_for(src: Path, out_dir: Path | None, suffix: str) -> Path:
    return (out_dir or src.parent) / f"{src.stem}{suffix}{src.suffix or '.pdf'}"


def plan(srcs, out_dir: Path | None = None, suffix: str = resources.DEFAULT_SUFFIX) -> list[Job]:
    jobs = [Job(i, Path(s), output_for(Path(s), out_dir, suffix)) for i, s in enumerate(srcs, 1)]
    for j in jobs:
        # Never sign in place, whatever the settings say.
        if j.out.resolve() == j.src.resolve():
            raise ValueError(f"the output for {j.src.name} would replace the original; "
                             "choose a suffix or another output folder")
    return jobs


def collisions(jobs: list[Job]) -> list[Job]:
    """Jobs whose output exists, or that two inputs would share."""
    taken, clash = set(), []
    for j in jobs:
        if j.out is None:
            continue
        key = str(j.out.resolve())
        if j.out.exists() or key in taken:
            clash.append(j)
        taken.add(key)
    return clash


def _numbered(path: Path, taken: set) -> Path:
    n = 2
    while True:
        cand = path.with_name(f"{path.stem}_{n}{path.suffix}")
        if not cand.exists() and str(cand.resolve()) not in taken:
            return cand
        n += 1


def apply_collision_policy(jobs: list[Job], policy: str) -> None:
    """policy: overwrite | rename | skip, applied to the whole batch."""
    if policy not in ("overwrite", "rename", "skip"):
        raise ValueError(f"unknown collision policy {policy!r}")
    clash = {j.id for j in collisions(jobs)}
    taken = set()
    for j in jobs:
        if j.out is None:
            continue
        key = str(j.out.resolve())
        if j.id in clash:
            if policy == "overwrite" and key not in taken:
                j.overwrite = True
            elif policy == "skip":
                j.status, j.out = SKIPPED, None
                continue
            else:  # rename; also a second input aiming at the same output
                j.out = _numbered(j.out, taken)
                key = str(j.out.resolve())
        taken.add(key)


# --------------------------------------------------------------------------
# running
# --------------------------------------------------------------------------
def _finalize(job: Job) -> None:
    """Move the finished temp file into place without ever replacing an
    existing file unless the batch chose overwrite."""
    if job.overwrite:
        os.replace(job.tmp, job.out)
        return
    while True:
        try:
            os.link(job.tmp, job.out)       # fails if the target exists
            os.unlink(job.tmp)
            return
        except FileExistsError:
            job.out = _numbered(job.out, set())   # appeared since planning
        except OSError as e:
            if e.errno not in (errno.EPERM, errno.ENOTSUP, errno.EXDEV, errno.EMLINK):
                raise
            # A file system without hard links (some network shares).
            if job.out.exists():
                job.out = _numbered(job.out, set())
                continue
            os.rename(job.tmp, job.out)
            return


def _remove(path: Path | None) -> None:
    if path is not None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass


class SigningSession:
    """One device, one login, any number of batches.

    open() reads the device and picks the certificate and chain (no PIN).
    login() makes the one login attempt. sign() runs a batch. close() ends
    the worker. Each step raises SessionError with a stable code on refusal.
    """

    def __init__(self, module: str, token_label: str | None = None,
                 chain_dir: Path | None = None, cert_id: str | None = None,
                 env: dict | None = None, audit_path: Path | None = None):
        self.module = module
        self.token_label = token_label
        self.chain_dir = chain_dir
        self.cert_id = cert_id
        self.audit_path = audit_path
        self.client = WorkerClient(env)
        self.opened: dict | None = None
        self.cert: dict | None = None

    def _raise(self, ev: dict):
        if ev["ev"] == "worker_exit":
            raise SessionError("worker_exit",
                               f"the signing process stopped unexpectedly (exit {ev['code']})", ev)
        raise SessionError(ev.get("code", "error"), ev.get("message", "error"), ev)

    def open(self, timeout: float = 60) -> dict:
        ev = self.client.request({"op": "open", "module": self.module,
                                  "token_label": self.token_label,
                                  "chain_dir": str(self.chain_dir) if self.chain_dir else None,
                                  "cert_id": self.cert_id},
                                 until={"opened"}, timeout=timeout)
        if ev["ev"] != "opened":
            self._raise(ev)
        self.opened, self.cert = ev, ev.get("cert")
        return ev

    def login(self, pin: str, confirm_final_try: bool = False, timeout: float = 120) -> dict:
        ev = self.client.request({"op": "login", "pin": pin,
                                  "confirm_final_try": confirm_final_try},
                                 until={"logged_in"}, timeout=timeout)
        if ev["ev"] != "logged_in":
            self._raise(ev)
        self.cert = ev["cert"]
        return ev

    def cancel(self) -> None:
        self.client.send({"op": "cancel"})

    def sign(self, jobs: list[Job], meta: dict | None = None, font: Path | None = None,
             on_event=None, file_timeout: float = 300) -> dict:
        """Run one batch. Updates each Job in place and returns counts.

        on_event(kind, job) is called with kind in progress / signed /
        failed / not_attempted, for the UI. If the worker goes silent for
        file_timeout seconds (a hung driver), it is stopped and the batch
        ends as if the card had been pulled.
        """
        notify = on_event or (lambda kind, job: None)
        for j in jobs:
            if j.status == BLOCKED:   # preflight refused it: say why, once
                self._audit(j)
        todo = [j for j in jobs if j.status == PENDING]
        by_id = {j.id: j for j in todo}
        for j in todo:
            j.out.parent.mkdir(parents=True, exist_ok=True)
            j.tmp = j.out.parent / f".{j.out.stem}.{uuid.uuid4().hex[:8]}.qessign-tmp"
        stop_reason = None
        in_flight = None
        sent = self.client.send({
            "op": "sign", "meta": meta or {}, "font": str(font) if font else None,
            "jobs": [{"id": j.id, "src": str(j.src), "tmp": str(j.tmp), "stamp": j.stamp,
                      "expect": j.expect} for j in todo]})
        while sent:
            try:
                ev = self.client.next_event(timeout=file_timeout)
            except WorkerTimeout:
                self.client.proc.kill()
                ev = {"ev": "worker_exit", "code": None,
                      "why": f"no answer from the signing device for {file_timeout:g} s"}
            kind = ev["ev"]
            if kind == "progress":
                in_flight = by_id.get(ev["id"])
                if in_flight:
                    notify("progress", in_flight)
            elif kind == "file_done":
                job = by_id[ev["id"]]
                in_flight = None
                if ev["ok"]:
                    try:
                        _finalize(job)
                        job.status, job.sha256 = SIGNED, ev["sha256"]
                        job.certs_embedded = ev.get("certs_embedded")
                        job.stamp_dropped = bool(ev.get("stamp_dropped"))
                    except OSError as e:
                        job.status, job.kind = FAILED, "file"
                        job.error = f"signed, but could not move into place: {e}"
                else:
                    job.status, job.kind, job.error = FAILED, ev["kind"], ev["error"]
                _remove(job.tmp)
                self._audit(job)
                notify(job.status, job)
            elif kind == "session_lost":
                stop_reason = f"session lost: {ev['reason']}"
            elif kind == "finished":
                if ev.get("cancelled"):
                    stop_reason = "cancelled"
                break
            elif kind == "worker_exit":
                stop_reason = ev.get("why") or (
                    f"the signing process stopped unexpectedly (exit {ev['code']})")
                if in_flight is not None and in_flight.status == PENDING:
                    in_flight.status, in_flight.kind = FAILED, "session"
                    in_flight.error = stop_reason
                    _remove(in_flight.tmp)
                    self._audit(in_flight)
                    notify(FAILED, in_flight)
                break
            elif kind == "error":
                stop_reason = f"{ev.get('code')}: {ev.get('message')}"
                break
        if not sent:
            stop_reason = "the signing process is not running"
        for j in todo:
            _remove(j.tmp)   # nothing half-written survives, whatever happened
            if j.status == PENDING:
                j.status, j.error = NOT_ATTEMPTED, stop_reason
                self._audit(j)
                notify(NOT_ATTEMPTED, j)
        return summarize(jobs, stop_reason)

    def _audit(self, job: Job) -> None:
        cert = self.cert or {}
        try:
            audit.append({
                # Absolute: the log lives elsewhere and outlives the terminal's folder.
                "input": os.path.abspath(job.src),
                "output": os.path.abspath(job.out) if job.status == SIGNED else None,
                "sha256": job.sha256,
                # The name without the ID number MUP puts in the CN; the
                # serial and issuer identify the certificate.
                "certificate": {"name": cert.get("display_name")
                                or stamp.display_name(cert.get("cn") or ""),
                                "serial": cert.get("serial"), "issuer": cert.get("issuer")},
                "level": "B-B", "tsa": None,
                "result": job.status, "error": job.error,
            }, self.audit_path)
        except OSError:
            pass   # the log must never stop a signing run

    def close(self) -> None:
        self.client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def summarize(jobs: list[Job], stop_reason: str | None = None) -> dict:
    counts = {s: sum(1 for j in jobs if j.status == s)
              for s in (SIGNED, FAILED, NOT_ATTEMPTED, SKIPPED, BLOCKED)}
    return {**counts, "stop_reason": stop_reason}
