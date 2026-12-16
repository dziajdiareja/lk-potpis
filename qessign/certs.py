"""Which certificate signs, and the CA chain embedded with it.

Rules, proven with a real card:
- Sign only with a certificate whose keyUsage asserts nonRepudiation. The
  MUP card also carries an authentication certificate; a signature made
  with it verifies but is not a qualified one. Never fall back to it.
- Pair the private key with its certificate by CKA_ID, never by label (the
  MUP card's keys have no label).
- Build the chain from the bundled CA folder by signature, not by name
  alone, up to a self-signed root, and refuse before any PIN if a link is
  missing.
"""

import datetime
import hashlib
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID


class CertError(Exception):
    """A refusal with a stable code the UI can translate."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class TokenCert:
    label: str
    cka_id: bytes
    cert: x509.Certificate | None
    role: str
    qualified: bool

    @property
    def cn(self) -> str:
        return common_name(self.cert) if self.cert is not None else self.label or "?"


def common_name(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else cert.subject.rfc4514_string()


def issuer_name(cert: x509.Certificate) -> str:
    attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else cert.issuer.rfc4514_string()


def classify(cert: x509.Certificate) -> tuple[str, bool]:
    """(role, qualified) from the keyUsage extension."""
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return "no keyUsage extension", False
    if ku.key_cert_sign:
        return "CA certificate", False
    if ku.content_commitment:  # a.k.a. nonRepudiation
        return "qualified signing (nonRepudiation)", True
    if ku.digital_signature:
        return "authentication only", False
    return "other", False


def describe(label: str, cka_id: bytes, der: bytes | None) -> TokenCert:
    try:
        cert = x509.load_der_x509_certificate(der) if der else None
    except ValueError:
        cert = None
    if cert is None:
        return TokenCert(label, cka_id, None, "unparseable certificate", False)
    role, qualified = classify(cert)
    return TokenCert(label, cka_id, cert, role, qualified)


def pick_signing_cert(certs: list[TokenCert], cert_id: bytes | None = None) -> TokenCert:
    """The one certificate to sign with, or CertError saying why not."""
    if cert_id is not None:
        chosen = [c for c in certs if c.cka_id == cert_id]
        if not chosen:
            raise CertError("unknown_cert_id", f"no certificate with id {cert_id.hex()}")
    else:
        chosen = [c for c in certs if c.qualified]
        if not chosen:
            raise CertError(
                "no_qualified_cert",
                "no certificate on this device asserts nonRepudiation; any other "
                "key would give a signature that is not a qualified one")
        if len(chosen) > 1:
            raise CertError(
                "multiple_qualified",
                "more than one qualified signing certificate: "
                + ", ".join(f"{c.cn} ({c.cka_id.hex()})" for c in chosen))
    cert = chosen[0]
    if not cert.qualified:
        raise CertError("not_qualified", f"{cert.cn} is {cert.role}; refusing to sign with it")
    if not cert.cka_id:
        raise CertError("no_cka_id", "the signing certificate has no CKA_ID, so its key "
                                     "cannot be matched")
    return cert


def load_ca_certs(directory: Path) -> list[x509.Certificate]:
    certs = []
    for p in sorted(directory.iterdir()):
        if p.suffix.lower() not in (".pem", ".crt", ".cer", ".der"):
            continue
        raw = p.read_bytes()
        try:
            if b"-----BEGIN CERTIFICATE-----" in raw:
                certs.extend(x509.load_pem_x509_certificates(raw))
            else:
                certs.append(x509.load_der_x509_certificate(raw))
        except ValueError:
            continue  # not a certificate; ignore rather than fail the batch
    return certs


def issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    """Name match AND a signature that verifies under the parent's key."""
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:
        return False


def build_chain(leaf: x509.Certificate, cas: list[x509.Certificate]):
    """(chain, missing): [intermediate, ..., root] and the issuer that could
    not be found, or None once a self-signed root is reached."""
    chain, current = [], leaf
    for _ in range(10):  # no real chain is this deep; stops a loop
        if current is not leaf and issued_by(current, current):
            return chain, None
        parents = [c for c in cas if issued_by(current, c)]
        if not parents:
            return chain, current.issuer.rfc4514_string()
        chain.append(parents[0])
        current = parents[0]
    return chain, "chain longer than 10 certificates"


def chain_for(cert: TokenCert, chain_dir: Path) -> list[x509.Certificate]:
    if cert.cert is None:
        raise CertError("unparseable", "the signing certificate could not be parsed")
    if not chain_dir.is_dir():
        raise CertError("no_chain_dir", f"no CA certificate folder at {chain_dir}")
    chain, missing = build_chain(cert.cert, load_ca_certs(chain_dir))
    if missing:
        raise CertError("chain_incomplete",
                        f"certificate chain incomplete: no CA certificate for issuer {missing}")
    return chain


def check_dates(cert: TokenCert, now: datetime.datetime | None = None) -> None:
    """CertError unless the certificate is valid now. Checked when the device
    is opened, before any PIN where the token shows its certificates: a
    signature made outside the validity period is worthless to the
    recipient, and nothing about it can be fixed afterwards."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    c = cert.cert
    if now < c.not_valid_before_utc:
        raise CertError("cert_not_yet_valid",
                        f"the signing certificate is valid from {c.not_valid_before_utc:%Y-%m-%d}")
    if now > c.not_valid_after_utc:
        raise CertError("cert_expired",
                        f"the signing certificate expired on {c.not_valid_after_utc:%Y-%m-%d}")


def sha256_hex(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()


def summary(cert: x509.Certificate) -> dict:
    """What events and the audit log say about a certificate."""
    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "cn": common_name(cert),
        "issuer": issuer_name(cert),
        "serial": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "valid_now": cert.not_valid_before_utc <= now <= cert.not_valid_after_utc,
        "sha256": sha256_hex(cert),
    }
