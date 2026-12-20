"""The signing worker: a child process that owns the PKCS#11 module, the
session and the PIN for its whole life.

Why a separate process: the PKCS#11 module is C code loaded into this
process. A card pulled mid-operation can crash it with a segfault. Here that
kills only the worker; the app sees the exit, marks the batch, and lives.

Threads: the main thread reads requests from stdin, so a cancel arrives even
while a file is being signed. Every PKCS#11 call happens on the one "pkcs11"
thread, in order, from a queue.

stdout carries protocol events only. Anything else that writes to stdout
(a C library, a stray print) is redirected to stderr at start-up so it can
never corrupt the protocol stream.

PIN: received once in the login request and handed to the module. Python
cannot reliably wipe a str from memory, so "cleared after use" is
best-effort here, a known limit and not a claim.
"""

import hashlib
import io
import os
import queue
import sys
import threading
import traceback
from pathlib import Path

from . import certs as certmod
from . import protocol, resources, stamp
from .backends import BackendError, PKCS11Backend, is_session_error, open_backend


def _protocol_stream():
    fd = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    try:
        sys.stdin.reconfigure(encoding="utf-8")
    except Exception:
        pass
    return os.fdopen(fd, "w", encoding="utf-8", buffering=1)


class Emitter:
    def __init__(self, stream):
        self._stream = stream
        self._lock = threading.Lock()

    def __call__(self, ev: str, **fields):
        with self._lock:
            self._stream.write(protocol.encode({"ev": ev, **fields}))
            self._stream.flush()


def open_for_signing(stream):
    """pyHanko's incremental writer for `stream`, parsed strictly first.

    A hybrid-reference file has a classic xref table whose trailer also
    points (/XRefStm) to an xref stream, for old readers. Word writes
    them, and so does at least one signing service (seen 2026-12 on a
    contract signed with an EID RS Sign certificate). Such a file parses
    strictly, but in strict mode pyHanko then refuses to sign it, and to
    validate its signatures, as a guard against readers that disagree
    about hybrids. The readers in play here (Acrobat, PDFium in the
    preview, pyHanko) all support them, so once the strict parse has
    passed, a hybrid file is reopened non-strict. preflight does the same.
    """
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    writer = IncrementalPdfFileWriter(stream)
    if writer.prev.xrefs.hybrid_xrefs_present:
        stream.seek(0)
        writer = IncrementalPdfFileWriter(stream, strict=False)
    return writer


def _free_field_name(writer) -> str:
    """A signature field name not already used in the document."""
    names = set()
    try:
        stack = list(writer.root["/AcroForm"]["/Fields"])
    except Exception:
        stack = []
    while stack:
        field = stack.pop().get_object()
        if "/T" in field:
            names.add(str(field["/T"]))
        stack.extend(field.get("/Kids", []))
    n = 1
    while f"Potpis{n}" in names:
        n += 1
    return f"Potpis{n}"


def is_certified(writer) -> bool:
    """A certification (DocMDP) signature is present.

    pyHanko, and so preflight and the validators that follow it, rate a new
    *visible* signature field after certification as a change the author
    did not allow, so the certifying signature would then read "modified".
    Where /P 1 forbids any change, preflight blocks the file before this;
    with /P 2 or 3 signing is allowed, but only invisibly.
    """
    root = writer.root
    try:
        if "/DocMDP" in root["/Perms"]:
            return True
    except Exception:
        pass
    try:
        stack = list(root["/AcroForm"]["/Fields"])
    except Exception:
        stack = []
    while stack:
        try:
            field = stack.pop().get_object()
            stack.extend(field.get("/Kids", []))
            for ref in field["/V"].get_object().get("/Reference", []):
                if ref.get_object().get("/TransformMethod") == "/DocMDP":
                    return True
        except Exception:
            continue
    return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class Worker:
    def __init__(self, emit: Emitter):
        self.emit = emit
        self.cancel = threading.Event()
        self.backend = None
        self.cert = None       # certmod.TokenCert chosen for signing
        self.chain = []
        self.chain_dir = resources.CERTS_DIR
        self.cert_id = None
        self.logged_in = False

    # ---- loop ---------------------------------------------------------
    def run(self, requests: "queue.Queue[dict]") -> None:
        while True:
            msg = requests.get()
            op = msg.get("op")
            try:
                if op == "close":
                    self._close()
                    self.emit("closed")
                    return
                handler = {"probe": self._probe, "open": self._open,
                           "login": self._login, "sign": self._sign}.get(op)
                if handler is None:
                    self.emit("error", op=op, code="bad_request", message=f"unknown op {op!r}")
                else:
                    handler(msg)
            except BackendError as e:
                self.emit("error", op=op, code=e.code, message=str(e), **e.extra)
            except certmod.CertError as e:
                self.emit("error", op=op, code=e.code, message=str(e))
            except stamp.StampError as e:
                self.emit("error", op=op, code="stamp", message=str(e))
            except Exception as e:
                traceback.print_exc()  # stderr: the app keeps the tail for diagnostics
                self.emit("error", op=op, code="internal", message=f"{type(e).__name__}: {e}")
            finally:
                msg.pop("pin", None)

    # ---- ops ----------------------------------------------------------
    def _probe(self, msg):
        module = msg["module"]
        try:
            self.emit("probe", module=module, devices=PKCS11Backend.probe(module))
        except Exception as e:
            self.emit("probe", module=module, error=f"{type(e).__name__}: {e}")

    def _cert_event(self):
        c = self.cert
        return {**certmod.summary(c.cert), "id": c.cka_id.hex(), "role": c.role,
                "display_name": stamp.display_name(c.cn)}

    def _select_cert(self, certs):
        cert = certmod.pick_signing_cert(certs, self.cert_id)
        certmod.check_dates(cert)
        self.chain = certmod.chain_for(cert, self.chain_dir)
        self.cert = cert

    def _open(self, msg):
        self._close()
        if msg.get("chain_dir"):
            self.chain_dir = Path(msg["chain_dir"])
        self.cert_id = bytes.fromhex(msg["cert_id"]) if msg.get("cert_id") else None
        self.backend = open_backend(msg["module"], msg.get("token_label"))
        try:
            # Choose the certificate and its chain before any PIN when the
            # token allows it, so a refusal never costs a login attempt.
            certs = self.backend.certificates()
            if certs is not None:
                self._select_cert(certs)
        except Exception:
            self._close()
            raise
        self.emit("opened", token=self.backend.token_info(), pin_state=self.backend.pin_state(),
                  cert=self._cert_event() if self.cert else None,
                  chain=[certmod.summary(c) for c in self.chain] if self.cert else None)

    def _login(self, msg):
        if self.backend is None:
            raise BackendError("not_open", "no device is open")
        if self.logged_in:
            raise BackendError("already_logged_in", "already logged in")
        state = self.backend.pin_state()
        if state == "locked":
            raise BackendError("pin_locked", "the PIN is blocked", pin_state=state)
        if state == "final_try" and not msg.get("confirm_final_try"):
            raise BackendError("final_try_unconfirmed",
                               "one wrong PIN will block the device; confirm explicitly",
                               pin_state=state)
        pin = msg.get("pin") or ""
        if not pin:
            raise BackendError("pin_empty", "no PIN given; no login attempted")
        if self.cert is not None:      # the app may have stayed open past the last day
            certmod.check_dates(self.cert)
        # One attempt. Never retried here, whatever the error.
        self.backend.login(pin)
        del pin
        self.logged_in = True
        try:
            if self.cert is None:  # certificates were hidden until login
                self._select_cert(self.backend.certificates() or [])
            key_ids = self.backend.private_key_ids()
            if key_ids is not None and self.cert.cka_id not in key_ids:
                raise BackendError("key_not_found",
                                   "no private key shares the signing certificate's id")
            # CKA_ALWAYS_AUTHENTICATE: the PIN again before every signature,
            # a context-specific login that python-pkcs11 cannot do. Refused
            # here rather than failing on the first file. MUP cards do not set it.
            if self.backend.always_authenticate(self.cert.cka_id):
                raise BackendError("pin_per_signature",
                                   "this key asks for the PIN before every signature "
                                   "(CKA_ALWAYS_AUTHENTICATE), which is not supported")
        except Exception:
            self._close()  # nothing to sign with: never stay logged in
            raise
        self.emit("logged_in", cert=self._cert_event(),
                  chain=[certmod.summary(c) for c in self.chain])

    def _sign(self, msg):
        if not self.logged_in:
            raise BackendError("not_logged_in", "log in first")
        try:
            certmod.check_dates(self.cert)     # a session can outlast the certificate
        except certmod.CertError:
            self._close()
            raise
        from pyhanko.pdf_utils.reader import PdfFileReader
        from pyhanko.sign import fields, signers

        self.cancel.clear()
        jobs = msg["jobs"]
        meta_in = msg.get("meta") or {}
        style = None
        if any(j.get("stamp") for j in jobs):
            font = Path(msg.get("font") or resources.FONT)
            stamp.check_font(font)
            style = stamp.stamp_style(font, with_reason=bool(meta_in.get("reason")))
        # The caption is written here, from the certificate that signs: the
        # app sends only how to write it (script, case), never a name.
        name_style = meta_in.get("name_style") or {}
        caption = stamp.styled_name(self.cert.cn, name_style.get("script", "original"),
                                    name_style.get("case", "original"))
        signer = self.backend.signer(self.cert, self.chain)

        signed = failed = 0
        cancelled = False
        for job in jobs:
            if self.cancel.is_set():
                cancelled = True
                break
            jid, src, tmp = job["id"], Path(job["src"]), Path(job["tmp"])
            self.emit("progress", id=jid)
            try:
                # Signed from these bytes, read once: exactly what was checked
                # (and shown), or nothing. A file replaced in between (a sync
                # tool, a colleague) is refused, not signed unseen.
                data = src.read_bytes()
                if job.get("expect") and hashlib.sha256(data).hexdigest() != job["expect"]:
                    failed += 1
                    self.emit("file_done", id=jid, ok=False, kind="changed",
                              error="the file changed after it was checked")
                    continue
                with io.BytesIO(data) as inf:
                    writer = open_for_signing(inf)
                    field = _free_field_name(writer)
                    stamped = bool(job.get("stamp"))
                    stamp_dropped = stamped and is_certified(writer)
                    meta = signers.PdfSignatureMetadata(
                        field_name=field,
                        subfilter=fields.SigSeedSubFilter.PADES,
                        reason=meta_in.get("reason") or None,
                        location=meta_in.get("location") or None,
                        contact_info=meta_in.get("contact") or None,
                    )
                    with open(tmp, "xb") as outf:
                        if stamped and not stamp_dropped:
                            spec = fields.SigFieldSpec(
                                sig_field_name=field, on_page=job["stamp"]["page"],
                                box=tuple(job["stamp"]["box"]))
                            signers.PdfSigner(meta, signer=signer, stamp_style=style,
                                              new_field_spec=spec).sign_pdf(
                                writer, output=outf,
                                appearance_text_params={"signer_name": caption,
                                                        "reason": meta_in.get("reason") or ""})
                        else:
                            signers.sign_pdf(writer, meta, signer=signer, output=outf)
                        outf.flush()
                        os.fsync(outf.fileno())
                with open(tmp, "rb") as f:
                    sig = PdfFileReader(f).embedded_signatures[-1]
                    embedded = len(sig.signed_data["certificates"])
                signed += 1
                self.emit("file_done", id=jid, ok=True, field=field,
                          sha256=_sha256_file(tmp), certs_embedded=embedded,
                          stamp_dropped=stamp_dropped)
            except Exception as e:
                failed += 1
                error = f"{type(e).__name__}: {e}".rstrip(": ")
                if is_session_error(e):
                    error = ("the signing device stopped responding; was the card "
                             f"removed? ({error})")
                    self.emit("file_done", id=jid, ok=False, kind="session", error=error)
                    self.emit("session_lost", id=jid, reason=error)
                    self.logged_in = False
                    break
                self.emit("file_done", id=jid, ok=False, kind="file", error=error)
        self.emit("finished", signed=signed, failed=failed, cancelled=cancelled)

    def _close(self):
        if self.backend is not None:
            self.backend.close()
        self.backend = None
        self.cert = None
        self.chain = []
        self.logged_in = False


def main() -> None:
    import signal

    signal.signal(signal.SIGINT, signal.SIG_IGN)   # cancel comes over the protocol
    emit = Emitter(_protocol_stream())
    worker = Worker(emit)
    requests: "queue.Queue[dict]" = queue.Queue()
    thread = threading.Thread(target=worker.run, args=(requests,), name="pkcs11", daemon=True)
    thread.start()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = protocol.decode(line)
        except ValueError:
            # Never echo the line: it may hold a PIN.
            emit("error", op=None, code="bad_request", message="not a JSON object")
            continue
        if msg.get("op") == "cancel":
            worker.cancel.set()
            continue
        requests.put(msg)
        if msg.get("op") == "close":
            break
    else:
        requests.put({"op": "close"})  # the app went away: clean up
    thread.join(timeout=60)


if __name__ == "__main__":
    main()
