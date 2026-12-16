"""Signing-device access behind one narrow interface.

PKCS11Backend talks to a real token through python-pkcs11. SoftBackend is
a software key for the test suite only. It refuses to load unless
QESSIGN_TEST_BACKEND=1, because a qualified signature has to come from the
certified device, never from a key file.

Both are used only inside the worker process, from one thread.
"""

import json
import os
import signal
import time
from pathlib import Path

from . import certs as certmod

PIN_STATES = ("normal", "low", "final_try", "locked")


class BackendError(Exception):
    """A refusal or failure with a stable code; `extra` goes into the event."""

    def __init__(self, code: str, message: str, **extra):
        super().__init__(message)
        self.code = code
        self.extra = extra


def is_session_error(exc: BaseException) -> bool:
    """True when the device or session is gone or unusable.

    Any PKCS#11 error while signing counts: PDF problems never raise one,
    and continuing to hammer a suspect session risks the card. The batch
    stops instead (a session-level error).
    """
    import pkcs11.exceptions as pe

    try:
        from pyhanko.sign.pkcs11 import PKCS11Error as PyhankoPKCS11Error
    except ImportError:  # pragma: no cover
        PyhankoPKCS11Error = ()
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, pe.PKCS11Error) or (PyhankoPKCS11Error and isinstance(exc, PyhankoPKCS11Error)):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _asn1(cert):
    from asn1crypto import x509 as asn1_x509
    from cryptography.hazmat.primitives.serialization import Encoding

    return asn1_x509.Certificate.load(cert.public_bytes(Encoding.DER))


# --------------------------------------------------------------------------
# real tokens
# --------------------------------------------------------------------------
class PKCS11Backend:
    def __init__(self, module: str, token_label: str | None = None):
        import pkcs11

        try:
            self.lib = pkcs11.lib(module)
        except Exception as e:
            raise BackendError("module_load_failed", f"could not load {module}: {e}")
        self.token = self._find_token(token_label)
        self.session = None

    @staticmethod
    def probe(module: str) -> list[dict]:
        """Recognised tokens behind this module, without logging in.

        SafeSign reports a token present in a reader holding a MUP card,
        then raises TokenNotRecognised: that is "not this module's device",
        not an error. Its placeholder "UNAVAILABLE n" slots never hold a
        token and so never appear here.
        """
        import pkcs11

        lib = pkcs11.lib(module)
        found = []
        for slot in lib.get_slots(token_present=True):
            try:
                t = slot.get_token()
            except Exception:
                continue
            found.append({"slot": slot.slot_description.strip(), "label": t.label,
                          "manufacturer": t.manufacturer_id, "model": t.model})
        return found

    def _find_token(self, label):
        tokens = []
        for slot in self.lib.get_slots(token_present=True):
            try:
                tokens.append(slot.get_token())
            except Exception:
                continue  # not recognised by this module
        if label is not None:
            tokens = [t for t in tokens if t.label == label]
        if not tokens:
            raise BackendError("no_token", "no recognised token is present"
                               + (f" with label {label!r}" if label else ""))
        if len(tokens) > 1:
            raise BackendError("multiple_tokens", "more than one token is present",
                               labels=[t.label for t in tokens])
        return tokens[0]

    def token_info(self) -> dict:
        t = self.token
        return {"label": t.label, "manufacturer": t.manufacturer_id, "model": t.model}

    def pin_state(self) -> str:
        """From CK_TOKEN_INFO flags, re-read so it is current. An exact count
        of remaining attempts is not portably available."""
        from pkcs11.constants import TokenFlag

        try:
            flags = self.token.slot.get_token().flags
        except Exception:
            flags = self.token.flags
        for name, state in (("USER_PIN_LOCKED", "locked"), ("USER_PIN_FINAL_TRY", "final_try"),
                            ("USER_PIN_COUNT_LOW", "low")):
            flag = getattr(TokenFlag, name, None)
            if flag is not None and flags & flag:
                return state
        return "normal"

    def _certs_from(self, session) -> list[certmod.TokenCert]:
        from pkcs11 import Attribute, ObjectClass

        out = []
        for obj in session.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE}):
            def attr(a, default):
                try:
                    return obj[a]
                except Exception:
                    return default
            out.append(certmod.describe(attr(Attribute.LABEL, ""), bytes(attr(Attribute.ID, b"")),
                                        bytes(attr(Attribute.VALUE, b"")) or None))
        return out

    def certificates(self) -> list[certmod.TokenCert] | None:
        """Certificates readable without a PIN, or None if this token hides
        them until login."""
        if self.session is not None:
            return self._certs_from(self.session)
        try:
            with self.token.open() as public:
                return self._certs_from(public)
        except Exception:
            return None

    def login(self, pin: str) -> None:
        import pkcs11.exceptions as pe

        try:
            self.session = self.token.open(user_pin=pin)
        except pe.PinIncorrect:
            raise BackendError("pin_incorrect", "wrong PIN", pin_state=self.pin_state())
        except pe.PinLocked:
            raise BackendError("pin_locked", "the PIN is blocked", pin_state="locked")
        except (pe.PinLenRange, pe.PinInvalid):
            raise BackendError("pin_invalid", "the PIN has the wrong length or format",
                               pin_state=self.pin_state())
        except Exception as e:
            raise BackendError("login_failed", f"login failed: {type(e).__name__}: {e}",
                               pin_state=self.pin_state())

    def private_key_ids(self) -> list[bytes] | None:
        """CKA_IDs of the private keys, or None if the module hides them."""
        from pkcs11 import Attribute, ObjectClass

        try:
            keys = list(self.session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY}))
        except Exception:
            return None
        ids = []
        for k in keys:
            try:
                ids.append(bytes(k[Attribute.ID]))
            except Exception:
                pass
        return ids or None

    def always_authenticate(self, cka_id: bytes):
        """The key's CKA_ALWAYS_AUTHENTICATE flag, or None if unreadable."""
        from pkcs11 import Attribute, ObjectClass

        try:
            for k in self.session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY,
                                               Attribute.ID: cka_id}):
                return bool(k[Attribute.ALWAYS_AUTHENTICATE])
        except Exception:
            return None
        return None

    def signer(self, cert: certmod.TokenCert, chain):
        from pyhanko.sign.pkcs11 import PKCS11Signer

        return PKCS11Signer(self.session, cert_id=cert.cka_id, key_id=cert.cka_id,
                            ca_chain=[_asn1(c) for c in chain])

    def close(self) -> None:
        if self.session is not None:
            try:
                self.session.close()
            except Exception:
                pass
            self.session = None


# --------------------------------------------------------------------------
# software key: tests only
# --------------------------------------------------------------------------
class SoftBackend:
    """A key file posing as a token, for the test suite.

    The folder holds key.pem, cert.pem (the signing certificate), optional
    token_certs.pem (more certificates "on the token", e.g. an
    authentication one) and config.json:

      {"pin": "1234", "pin_state": "normal", "label": "Soft token",
       "fail_on": 2,     # the 2nd signature raises DeviceRemoved
       "crash_on": 2,    # the 2nd signature kills the worker (SIGSEGV)
       "delay": 0.3,     # seconds per signature, like a slow card
       "key_ids": ["07"],  # CKA_IDs of the private keys (default: the certificate's, 01)
       "always_authenticate": true}
    """

    def __init__(self, folder: str):
        if os.environ.get("QESSIGN_TEST_BACKEND") != "1":
            raise BackendError("soft_backend_disabled",
                               "the software-key backend is for tests only")
        from cryptography import x509

        self.dir = Path(folder)
        self.cfg = json.loads((self.dir / "config.json").read_text())
        self.cert = x509.load_pem_x509_certificate((self.dir / "cert.pem").read_bytes())
        extra = self.dir / "token_certs.pem"
        self.extra = x509.load_pem_x509_certificates(extra.read_bytes()) if extra.exists() else []
        self.logged_in = False
        self.count = 0

    def token_info(self) -> dict:
        return {"label": self.cfg.get("label", "Soft token"), "manufacturer": "qessign tests",
                "model": "soft"}

    def pin_state(self) -> str:
        return self.cfg.get("pin_state", "normal")

    def certificates(self):
        from cryptography.hazmat.primitives.serialization import Encoding

        out = [certmod.describe("signing", b"\x01", self.cert.public_bytes(Encoding.DER))]
        for i, c in enumerate(self.extra, start=2):
            out.append(certmod.describe(f"extra{i}", bytes([i]), c.public_bytes(Encoding.DER)))
        return out

    def login(self, pin: str) -> None:
        if pin != self.cfg.get("pin"):
            raise BackendError("pin_incorrect", "wrong PIN", pin_state=self.pin_state())
        self.logged_in = True

    def private_key_ids(self):
        return [bytes.fromhex(h) for h in self.cfg.get("key_ids", ["01"])]

    def always_authenticate(self, cka_id):
        return bool(self.cfg.get("always_authenticate"))

    def signer(self, cert, chain):
        import pkcs11.exceptions as pe
        from asn1crypto import keys as asn1_keys
        from cryptography.hazmat.primitives import serialization
        from pyhanko.sign import signers
        from pyhanko_certvalidator.registry import SimpleCertificateStore

        key = serialization.load_pem_private_key((self.dir / "key.pem").read_bytes(), None)
        backend = self

        class _CountingSigner(signers.SimpleSigner):
            async def async_sign_raw(self, data, digest_algorithm, dry_run=False):
                if not dry_run:
                    backend.count += 1
                    time.sleep(backend.cfg.get("delay", 0))
                    if backend.cfg.get("crash_on") == backend.count:
                        os.kill(os.getpid(), signal.SIGSEGV)
                    if backend.cfg.get("fail_on") == backend.count:
                        raise pe.DeviceRemoved()
                return await super().async_sign_raw(data, digest_algorithm, dry_run)

        return _CountingSigner(
            signing_cert=_asn1(self.cert),
            signing_key=asn1_keys.PrivateKeyInfo.load(key.private_bytes(
                serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())),
            cert_registry=SimpleCertificateStore.from_certs([_asn1(c) for c in chain]),
        )

    def close(self) -> None:
        self.logged_in = False


def open_backend(module: str, token_label: str | None = None):
    if module.startswith("soft:"):
        return SoftBackend(module[len("soft:"):])
    return PKCS11Backend(module, token_label)
