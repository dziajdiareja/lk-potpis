"""Throwaway PKI, soft tokens and PDFs for the test suite.

Nothing here touches a real card. The certificates mimic the MUP layout:
root -> intermediate -> leaf with nonRepudiation (the signing one), plus an
authentication-only certificate on the same "token".
"""

import datetime as dt
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

PIN = "4321"   # test value only


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "RS"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject_cn, subject_key, issuer_cn, issuer_key, *, ca, usage, extra=(), valid=(-1, 365)):
    """valid: (first, last) day of validity, counted from today."""
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder()
         .subject_name(_name(subject_cn)).issuer_name(_name(issuer_cn))
         .public_key(subject_key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now + dt.timedelta(days=valid[0]))
         .not_valid_after(now + dt.timedelta(days=valid[1]))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(**usage), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()),
                        critical=False))
    for ext in extra:
        b = b.add_extension(ext, critical=False)
    if issuer_key is not subject_key:
        b = b.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def _usage(**on):
    names = ("digital_signature", "content_commitment", "key_encipherment",
             "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
             "encipher_only", "decipher_only")
    return {n: on.get(n, False) for n in names}


class PKI:
    """root -> intermediate -> {signing leaf, auth leaf}."""

    def __init__(self, signer_cn="ПЕТАР ПЕТРОВИЋ 123456789 Sign"):
        self.root_key, self.int_key = _key(), _key()
        self.sign_key, self.auth_key = _key(), _key()
        ca = _usage(key_cert_sign=True, crl_sign=True)
        self.root = _cert("Test Root CA", self.root_key, "Test Root CA", self.root_key,
                          ca=True, usage=ca)
        self.intermediate = _cert("Test Gradjani CA", self.int_key, "Test Root CA",
                                  self.root_key, ca=True, usage=ca)
        self.sign_cert = _cert(signer_cn, self.sign_key, "Test Gradjani CA", self.int_key,
                               ca=False, usage=_usage(content_commitment=True))
        self.auth_cert = _cert(signer_cn.replace("Sign", "Auth"), self.auth_key,
                               "Test Gradjani CA", self.int_key, ca=False,
                               usage=_usage(digital_signature=True, key_encipherment=True))

    def leaf(self, cn, usage, qc=None, valid=(-1, 365)):
        """(key, cert) issued by the intermediate; `qc` is a QCStatements DER value."""
        key = _key()
        extra = [x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.5.5.7.1.3"), qc)] if qc else []
        return key, _cert(cn, key, "Test Gradjani CA", self.int_key, ca=False,
                          usage=usage, extra=extra, valid=valid)

    def sign_file(self, src: Path, dst: Path, key=None, cert=None, *, field="Signature1",
                  lock_fields=False, permission=None, certify=False, subfilter="pades",
                  strict=True, md=None) -> Path:
        """Sign in-process with pyHanko, the way other people's software does.

        lock_fields + permission=NO_CHANGES is Acrobat's "Lock document after
        signing"; certify + permission is a certification signature."""
        from asn1crypto import keys as asn1_keys
        from pyhanko.sign import fields, signers
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
        from pyhanko_certvalidator.registry import SimpleCertificateStore

        key, cert = key or self.sign_key, cert or self.sign_cert
        signer = signers.SimpleSigner(
            signing_cert=asn1(cert),
            signing_key=asn1_keys.PrivateKeyInfo.load(key.private_bytes(
                serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())),
            cert_registry=SimpleCertificateStore.from_certs([asn1(self.intermediate), asn1(self.root)]))
        meta = signers.PdfSignatureMetadata(
            field_name=field, certify=certify,
            subfilter=fields.SigSeedSubFilter.PADES if subfilter == "pades"
            else fields.SigSeedSubFilter.ADOBE_PKCS7_DETACHED,
            **({"docmdp_permissions": permission} if certify else {}),
            **({"md_algorithm": md} if md else {}))
        spec = None
        if lock_fields:
            spec = fields.SigFieldSpec(field, field_mdp_spec=fields.FieldMDPSpec(fields.FieldMDPAction.ALL),
                                       doc_mdp_update_value=permission)
        with open(src, "rb") as f:
            out = signers.PdfSigner(meta, signer=signer, new_field_spec=spec).sign_pdf(
                IncrementalPdfFileWriter(f, strict=strict))
        dst.write_bytes(out.getvalue())
        return dst

    def write_chain_dir(self, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        for name, c in (("root.pem", self.root), ("int.pem", self.intermediate)):
            (folder / name).write_bytes(c.public_bytes(serialization.Encoding.PEM))
        return folder

    def write_token(self, folder: Path, *, signing="sign", extra=("auth",), pair=None,
                    **config) -> str:
        """A soft token folder; returns the module string for it.

        signing="auth" puts the authentication key/cert in the signing slot,
        so the token has no nonRepudiation certificate at all. pair=(key,
        cert) puts that pair there instead (an expired card, say).
        """
        folder.mkdir(parents=True, exist_ok=True)
        pairs = {"sign": (self.sign_key, self.sign_cert), "auth": (self.auth_key, self.auth_cert)}
        key, cert = pair or pairs[signing]
        (folder / "key.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        extra_pem = b"".join(pairs[e][1].public_bytes(serialization.Encoding.PEM)
                             for e in extra if e != signing)
        if extra_pem:
            (folder / "token_certs.pem").write_bytes(extra_pem)
        (folder / "config.json").write_text(json.dumps({"pin": PIN, **config}))
        return f"soft:{folder}"


def asn1(cert):
    from asn1crypto import x509 as asn1_x509

    return asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))


# QCStatements (ETSI EN 319 412-5), DER built by hand
QC_COMPLIANCE, QC_SSCD, QC_TYPE = "0.4.0.1862.1.1", "0.4.0.1862.1.4", "0.4.0.1862.1.6"
QCT_ESIGN, QCT_ESEAL = "0.4.0.1862.1.6.1", "0.4.0.1862.1.6.2"


def _tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 128:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def _oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for n in parts[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append((n & 0x7F) | 0x80)
            n >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, bytes(body))


def qc_statements(types=(QCT_ESIGN,), compliance=True, sscd=True) -> bytes:
    parts = []
    if compliance:
        parts.append(_tlv(0x30, _oid(QC_COMPLIANCE)))
    if sscd:
        parts.append(_tlv(0x30, _oid(QC_SSCD)))
    if types is not None:
        parts.append(_tlv(0x30, _oid(QC_TYPE) + _tlv(0x30, b"".join(_oid(t) for t in types))))
    return _tlv(0x30, b"".join(parts))


def make_pdf(path: Path, pages: int = 1, text: str = "test") -> Path:
    from pypdf import PdfWriter

    w = PdfWriter()
    for _ in range(pages):
        w.add_blank_page(width=595, height=842)
    w.add_metadata({"/Title": text})
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        w.write(f)
    return path


def encrypted_pdf(path: Path, user: str, owner: str = "owner", permissions: int = -1) -> Path:
    from pypdf import PdfWriter

    w = PdfWriter()
    w.add_blank_page(width=595, height=842)
    w.encrypt(user_password=user, owner_password=owner, permissions_flag=permissions,
              algorithm="AES-128")
    with open(path, "wb") as f:
        w.write(f)
    return path


def tamper(path: Path) -> Path:
    """Flip the header's minor version digit: inside the signed range, same length."""
    data = bytearray(path.read_bytes())
    assert data.startswith(b"%PDF-1.")
    data[7] = ord("4") if data[7] != ord("4") else ord("5")
    path.write_bytes(bytes(data))
    return path


def modify_after_signing(src: Path, dst: Path) -> Path:
    """An incremental update nobody signed: it edits the catalog."""
    import io
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    with open(src, "rb") as f:
        w = IncrementalPdfFileWriter(f)
        w.root["/Lang"] = generic.TextStringObject("sr")
        w.update_root()
        out = io.BytesIO()
        w.write(out)
    dst.write_bytes(out.getvalue())
    return dst


def change_first_page(src: Path, dst: Path) -> Path:
    """An incremental update nobody signed: new content for page 1."""
    import io
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    with open(src, "rb") as f:
        w = IncrementalPdfFileWriter(f, strict=False)
        page = w.root["/Pages"]["/Kids"][0]
        page["/Contents"] = w.add_object(
            generic.StreamObject(stream_data=b"BT /F1 24 Tf 72 700 Td (IZMENJENO) Tj ET"))
        w.update_container(page)
        out = io.BytesIO()
        w.write(out)
    dst.write_bytes(out.getvalue())
    return dst


# --------------------------------------------------------------------------
# hybrid-reference files
# --------------------------------------------------------------------------
# A hybrid file has a classic xref table whose trailer also points
# (/XRefStm) to an xref stream. The real case (2026-12, a contract signed
# with an EID RS Sign certificate): the signing software wrote an xref
# stream inside the signed bytes, listing its own objects, then appended an
# empty table whose trailer points to that stream. These helpers rebuild
# that shape from a test PDF.

def _tail(data: bytes):
    """(root ref, info ref or None, /Size, last startxref) of a PDF."""
    import io
    import re
    from pyhanko.pdf_utils.reader import PdfFileReader

    t = PdfFileReader(io.BytesIO(data), strict=False).trailer.flatten()
    root = t.raw_get("/Root")
    info = t.raw_get("/Info") if "/Info" in t else None
    start = int(re.findall(rb"startxref\s+(\d+)", data)[-1])
    return root, info, int(t["/Size"]), start


def _ref(obj) -> str:
    return f"{obj.idnum} {obj.generation} R"


def add_inner_xref_stream(src: Path, dst: Path, entries: dict[int, int]) -> tuple[int, int]:
    """Append an empty update carrying an xref stream that no table lists.

    The stream lists `entries` (object number -> offset) plus itself. All
    numbers are padded to a fixed width, so the update's length depends
    only on how many entries there are. Returns (object number, offset)."""
    data = src.read_bytes()
    root, info, size, prev = _tail(data)
    num, at = size, len(data) + 1
    rows = {**entries, num: at}
    body = b"".join(b"\x01" + off.to_bytes(4, "big") + b"\x00\x00" for _, off in sorted(rows.items()))
    index = " ".join(f"{n:<8d} 1" for n in sorted(rows))
    stream = (f"{num} 0 obj\n<</Type/XRef/Size {max(rows) + 1:<8d}/W[1 4 2]/Index[{index}]"
              f"/Length {len(body):<8d}>>\nstream\n").encode() + body + b"\nendstream\nendobj\n"
    table_at = at + len(stream)
    trailer = (f"xref\n0 0\ntrailer\n<</Size {num + 1}/Root {_ref(root)}"
               + (f"/Info {_ref(info)}" if info else "") + f"/Prev {prev}>>\n"
               f"startxref\n{table_at}\n%%EOF\n").encode()
    dst.write_bytes(data + b"\n" + stream + trailer)
    return num, at


def point_to_xref_stream(src: Path, dst: Path, stream_at: int | None) -> Path:
    """Append an empty table whose trailer points (/XRefStm) to the stream
    at `stream_at`: what makes the file hybrid, and nothing else. With
    None, a plain empty update."""
    data = src.read_bytes()
    root, info, size, prev = _tail(data)
    at = len(data)
    dst.write_bytes(data + (
        f"xref\n0 0\ntrailer\n<</Size {size}/Root {_ref(root)}"
        + (f"/Info {_ref(info)}" if info else "")
        + f"/Prev {prev}" + (f"/XRefStm {stream_at}" if stream_at is not None else "")
        + f">>\nstartxref\n{at}\n%%EOF\n").encode())
    return dst


def hybrid_pdf(path: Path, pages: int = 1) -> Path:
    """An unsigned hybrid file: its stream re-lists the page tree as is."""
    import io
    from pyhanko.pdf_utils.reader import PdfFileReader

    plain = make_pdf(path.with_name(path.stem + "_plain.pdf"), pages=pages)
    r = PdfFileReader(io.BytesIO(plain.read_bytes()))
    pages_ref = r.root.raw_get("/Pages").reference
    offset = r.xrefs.get_historical_ref(pages_ref, r.xrefs.total_revisions - 1)
    staged = path.with_name(path.stem + "_staged.pdf")
    _, at = add_inner_xref_stream(plain, staged, {pages_ref.idnum: offset})
    return point_to_xref_stream(staged, path, at)


def sign_like_eid_rs(pki, src: Path, dst: Path, *, stale_page=False) -> Path:
    """Sign `src` so the result has the real case's shape: an xref stream
    inside the signed bytes re-listing the signing revision's objects where
    they are, then an empty hybrid table after the signature pointing to it.

    The stream must sit in the signed bytes, before objects whose offsets
    are known only after signing, so this signs until the offsets it lists
    are the ones the signature produced (two or three rounds: the layout
    is fixed-width and pyHanko writes it the same way each time).

    stale_page lists the first page at its offset from before signing
    instead: the appended table then brings back the old page, a real
    change made to look like an empty one."""
    import io
    from pyhanko.pdf_utils.reader import PdfFileReader

    def read(p):
        return PdfFileReader(io.BytesIO(p.read_bytes()), strict=False)

    before = read(src)
    page_ref = before.root["/Pages"]["/Kids"].raw_get(0).reference
    old_page_at = before.xrefs.get_historical_ref(page_ref, before.xrefs.total_revisions - 1)
    staged = dst.with_name(dst.stem + "_staged.pdf")
    entries: dict[int, int] = {}
    for _ in range(5):
        want = dict(entries)
        if stale_page and page_ref.idnum in want:
            want[page_ref.idnum] = old_page_at
        num, at = add_inner_xref_stream(src, staged, want)
        pki.sign_file(staged, dst)
        r = read(dst)
        last = r.xrefs.total_revisions - 1
        got = {ref.idnum: r.xrefs.get_historical_ref(ref, last)
               for ref in r.xrefs.explicit_refs_in_revision(last)}
        if got == entries:
            break
        entries = got
    else:
        raise AssertionError("the signed offsets did not settle")
    assert page_ref.idnum in entries, "signing no longer rewrites the page"
    return point_to_xref_stream(dst, dst, at)


def add_empty_locked_field(src: Path, dst: Path, name="Prazno") -> Path:
    """An unsigned signature field carrying a /Lock (Action All, P 1)."""
    import io
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields

    with open(src, "rb") as f:
        w = IncrementalPdfFileWriter(f)
        fields.append_signature_field(w, fields.SigFieldSpec(
            name, box=(50, 50, 190, 121),
            field_mdp_spec=fields.FieldMDPSpec(fields.FieldMDPAction.ALL),
            doc_mdp_update_value=fields.MDPPerm.NO_CHANGES))
        out = io.BytesIO()
        w.write(out)
    dst.write_bytes(out.getvalue())
    return dst


def validate(path: Path, root: x509.Certificate, *, strict=True):
    """pyHanko's verdict on the last signature, trusting only `root`.
    strict=False for hybrid-reference files, which pyHanko otherwise refuses."""
    from asn1crypto import x509 as asn1_x509
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext

    trust = asn1_x509.Certificate.load(root.public_bytes(serialization.Encoding.DER))
    with open(path, "rb") as f:
        sig = PdfFileReader(f, strict=strict).embedded_signatures[-1]
        status = validate_pdf_signature(
            sig, ValidationContext(trust_roots=[trust], allow_fetching=False,
                                   revocation_mode="soft-fail"))
        return {"intact": status.intact, "valid": status.valid, "trusted": status.trusted,
                "coverage": status.coverage.name, "field": sig.field_name,
                "certs": len(sig.signed_data["certificates"]),
                "subfilter": str(sig.sig_object.get("/SubFilter"))}


def certification_status(path: Path, root: x509.Certificate) -> dict:
    """pyHanko's verdict on the first (certifying) signature, including
    whether what came after it is allowed by its DocMDP level."""
    from asn1crypto import x509 as asn1_x509
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext

    trust = asn1_x509.Certificate.load(root.public_bytes(serialization.Encoding.DER))
    with open(path, "rb") as f:
        sig = PdfFileReader(f).embedded_signatures[0]
        status = validate_pdf_signature(
            sig, ValidationContext(trust_roots=[trust], allow_fetching=False,
                                   revocation_mode="soft-fail"))
        return {"intact": status.intact, "valid": status.valid, "docmdp_ok": status.docmdp_ok}


def visible_rects(path: Path) -> list[bool]:
    """For each signature, in order: does its widget take up room on the page."""
    from pyhanko.pdf_utils.reader import PdfFileReader

    out = []
    with open(path, "rb") as f:
        for sig in PdfFileReader(f).embedded_signatures:
            rect = [float(v) for v in sig.sig_field.get("/Rect", [0, 0, 0, 0])]
            out.append(rect[2] - rect[0] > 0 and rect[3] - rect[1] > 0)
    return out


def pdf_with_link(path: Path) -> Path:
    """Two pages; page 2 carries a link whose destination is page 1, so the
    annotations of page 1 can also be reached through the link."""
    from pypdf import PdfWriter
    from pypdf.annotations import Link

    w = PdfWriter()
    for _ in range(2):
        w.add_blank_page(width=595, height=842)
    w.add_annotation(page_number=1, annotation=Link(rect=(50, 50, 200, 80), target_page_index=0))
    with open(path, "wb") as f:
        w.write(f)
    return path


def lock_like_acrobat(pki, src: Path, dst: Path, *, first="Signature1", field="Signature2",
                      lock="all", read_only=True, change=None) -> Path:
    """A second signature as Acrobat writes it with "Lock document after
    signing": in the same revision the earlier signed field `first` gets
    the ReadOnly flag. lock: "all", "none", or a list of field names for
    /Include. change(field_dict) edits the earlier field further."""
    from asn1crypto import keys as asn1_keys
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields, signers
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    signer = signers.SimpleSigner(
        signing_cert=asn1(pki.sign_cert),
        signing_key=asn1_keys.PrivateKeyInfo.load(pki.sign_key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),
        cert_registry=SimpleCertificateStore.from_certs([asn1(pki.intermediate), asn1(pki.root)]))
    with open(src, "rb") as f:
        w = IncrementalPdfFileWriter(f)
        for ref in w.root["/AcroForm"]["/Fields"]:
            fld = ref.get_object()
            if fld.get("/T") == first:
                if read_only:
                    fld["/Ff"] = generic.NumberObject(int(fld.get("/Ff", 0)) | 1)
                if change:
                    change(fld)
                w.mark_update(ref)
        spec = None
        if lock != "none":
            mdp = (fields.FieldMDPSpec(fields.FieldMDPAction.ALL) if lock == "all"
                   else fields.FieldMDPSpec(fields.FieldMDPAction.INCLUDE, fields=list(lock)))
            spec = fields.SigFieldSpec(field, field_mdp_spec=mdp,
                                       doc_mdp_update_value=fields.MDPPerm.NO_CHANGES)
        meta = signers.PdfSignatureMetadata(
            field_name=field, subfilter=fields.SigSeedSubFilter.ADOBE_PKCS7_DETACHED)
        out = signers.PdfSigner(meta, signer=signer, new_field_spec=spec).sign_pdf(w)
    dst.write_bytes(out.getvalue())
    return dst


def free_unused_object(src: Path, dst: Path) -> Path:
    """Append an update whose xref frees, with generation 0, an object
    number never used: harmless, and refused by pyHanko's strict reader
    outside the first revision (seen in a contract Acrobat signed)."""
    import re

    data = src.read_bytes()
    prev = int(re.findall(rb"startxref\s+(\d+)", data)[-1])
    trailer = re.findall(rb"trailer\s*<<(.*?)>>\s*startxref", data, re.S)[-1]
    size = int(re.search(rb"/Size\s+(\d+)", trailer).group(1))
    root = re.search(rb"/Root\s+(\d+ \d+ R)", trailer).group(1)
    if not data.endswith(b"\n"):
        data += b"\n"
    at = len(data)
    data += (b"xref\n%d 1\n0000000000 00000 f\r\ntrailer\n<< /Size %d /Root %s /Prev %d >>\n"
             b"startxref\n%d\n%%%%EOF\n" % (size, size + 1, root, prev, at))
    dst.write_bytes(data)
    return dst
