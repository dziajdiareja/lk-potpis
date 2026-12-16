"""Preflight (milestone M2): what a PDF is, before any PIN.

Read-only, no token, no network, runs in the app's own process.
It answers two things per file:

- Can it be signed at all? Only what is genuinely impossible blocks: an
  unreadable file, an encrypted one, or a lock that our signature would
  break. Everything else is information.
- What do the signatures already in it say? Each gets one of four
  verdicts, never a bare valid/invalid, with the reason always shown:

    ok        Ispravan: intact, and the chain reaches a Serbian
              qualified CA in the bundled trust store
    unknown   Nije moguće proveriti: intact, but trust could not be
              established (unknown issuer, expired with no timestamp, ...).
              Not a failure, and must not look like one.
    modified  Dokument je izmenjen nakon potpisivanja: the signed bytes
              changed, or (last signature only) the file was changed after it
    broken    Potpis je neispravan: the signature itself does not verify or
              cannot be read

Revocation is not checked here (offline by default, an explicit action
later), and neither is legal qualified status.

The signature-reading and lock rules: per-signature parsing so one broken
signature cannot hide the rest, /P 1 in a field lock, FieldMDP or DocMDP,
and the Halcom rule for qualified certificates without nonRepudiation.
"""

import base64
import hashlib
import re
from contextlib import suppress
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from . import resources, stamp

# Document statuses
READY, SIGNED_BEFORE, AUTH_SIGNED, LOCKED, ENCRYPTED, ERROR = (
    "ready", "signed_before", "auth_signed", "locked", "encrypted", "error")

OK, UNKNOWN, MODIFIED, BROKEN = "ok", "unknown", "modified", "broken"

VERDICT_TEXT = {
    OK: "Ispravan",
    UNKNOWN: "Nije moguće proveriti",
    MODIFIED: "Dokument je izmenjen nakon potpisivanja",
    BROKEN: "Potpis je neispravan",
}

_QCS_COMPLIANCE = "0.4.0.1862.1.1"
_QCS_TYPE = "0.4.0.1862.1.6"
_QCT_ESIGN = "0.4.0.1862.1.6.1"


# --------------------------------------------------------------------------
# results
# --------------------------------------------------------------------------
@dataclass
class SignatureReport:
    field: str
    verdict: str
    reason: str                       # Serbian, always shown with the verdict
    signer: str | None = None         # from the certificate, without ID number
    signer_cn: str | None = None
    issuer: str | None = None
    subfilter: str | None = None
    claimed_time: str | None = None   # the signer's own clock; not trustworthy
    auth_key: bool = False            # made with an authentication key: not a QES
    lock: str | None = None           # why this signature blocks a new one
    last: bool = False
    notes: list = field(default_factory=list)

    @property
    def verdict_text(self) -> str:
        return VERDICT_TEXT[self.verdict]


@dataclass
class Report:
    path: Path
    status: str
    message: str = ""
    advice: str = ""
    signatures: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    pages: int | None = None
    trust_snapshot: str | None = None
    sha256: str | None = None     # of the bytes checked: signing refuses other bytes

    @property
    def signable(self) -> bool:
        return self.status in (READY, SIGNED_BEFORE, AUTH_SIGNED)

    @property
    def alarm(self) -> bool:
        """An existing signature is invalid, or the document changed after it."""
        return any(s.verdict in (MODIFIED, BROKEN) for s in self.signatures)

    @property
    def needs_ack(self) -> bool:
        """Signable only after the person explicitly says so: signed with an
        authentication key, or carrying a signature that does not hold."""
        return self.status == AUTH_SIGNED or (self.signable and self.alarm)

    @property
    def warn(self) -> bool:
        return bool(self.notes) or any(s.verdict != OK or s.notes for s in self.signatures)

    @property
    def label(self) -> str:
        """The left-panel label, in Serbian."""
        if self.signable and self.alarm:
            if any(s.verdict == MODIFIED for s in self.signatures):
                return "Izmenjen posle potpisa"
            return "Neispravan potpis"
        if self.status == READY:
            return "Spreman ⚠" if self.warn else "Spreman"
        if self.status == SIGNED_BEFORE:
            n = len(self.signatures)
            word = "potpis" if n % 10 == 1 and n % 100 != 11 else "potpisa"
            return f"{n} {word}" + (" ⚠" if self.warn else "")
        return {AUTH_SIGNED: "Potpisan AUTH ključem", LOCKED: "Zaključan",
                ENCRYPTED: "Zaštićen lozinkom", ERROR: "Greška"}[self.status]


# --------------------------------------------------------------------------
# trust store
# --------------------------------------------------------------------------
@dataclass
class TrustStore:
    roots: list                # asn1crypto certificates
    snapshot: str | None       # date of the bundled Serbian list

    @staticmethod
    def from_pem_files(paths, snapshot=None) -> "TrustStore":
        roots, seen = [], set()
        for path in paths:
            for cert in _pem_certs(Path(path).read_text(encoding="utf-8", errors="replace")):
                digest = hashlib.sha256(cert.dump()).hexdigest()
                if digest not in seen:
                    seen.add(digest)
                    roots.append(cert)
        return TrustStore(roots, snapshot)


def _pem_certs(text: str) -> list:
    from asn1crypto import x509

    out = []
    for block in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S):
        with suppress(Exception):   # one bad block must not drop the others
            out.append(x509.Certificate.load(base64.b64decode("".join(block.split()))))
    return out


@lru_cache(maxsize=1)
def default_trust() -> TrustStore:
    """Bundled Serbian list + the signing chain + the user's own drop-in roots."""
    files = sorted(resources.TRUST_DIR.glob("*.pem")) + sorted(resources.CERTS_DIR.glob("*.pem"))
    user = resources.user_trust_dir()
    if user.is_dir():
        files += sorted(user.glob("*.pem"))
    snap = resources.TRUST_DIR / "SNAPSHOT"
    return TrustStore.from_pem_files(files, snap.read_text().strip() if snap.exists() else None)


# --------------------------------------------------------------------------
# certificates
# --------------------------------------------------------------------------
def _qc_flags(cert):
    """(QcCompliance, QcType OIDs or None), or None when unreadable."""
    from pyhanko.sign.ades.qualified_asn1 import get_qc_statements

    try:
        compliance, types = False, None
        for st in get_qc_statements(cert):
            sid = st["statement_id"].dotted
            if sid == _QCS_COMPLIANCE:
                compliance = True
            elif sid == _QCS_TYPE:
                types = sorted(set(types or []) | {t.dotted for t in st["statement_info"]})
        return compliance, types
    except Exception:
        return None


def declares_qualified_esig(cert) -> bool:
    """The certificate itself says it is a qualified e-signature certificate.

    Halcom's qualified certificates carry only digitalSignature, not
    nonRepudiation; this is what keeps them from being reported as
    authentication keys (seen in real documents)."""
    flags = _qc_flags(cert)
    return bool(flags and flags[0] and flags[1] in (None, [_QCT_ESIGN]))


def is_auth_key(cert) -> bool:
    """Signed with an authentication key: no nonRepudiation, and the
    certificate does not declare itself a qualified e-signature one."""
    try:
        usage = cert.key_usage_value
    except Exception:
        return False
    if usage is None:
        return False          # no keyUsage at all: not enough to accuse anyone
    return "non_repudiation" not in usage.native and not declares_qualified_esig(cert)


def _cn(name) -> str | None:
    with suppress(Exception):
        return name.native.get("common_name")
    return None


# --------------------------------------------------------------------------
# signatures
# --------------------------------------------------------------------------
@dataclass
class _Unreadable:
    field_name: str
    sig_field: object
    sig_object: object
    signed_revision: int
    empty: bool


def _read_signatures(reader) -> list:
    """Every filled signature field (document timestamps included), in
    signing order. One that cannot be parsed becomes _Unreadable instead
    of failing the whole file."""
    from pyhanko.pdf_utils import generic
    from pyhanko.sign.fields import SigSeedSubFilter, enumerate_sig_fields
    from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature, extract_contents

    found = []
    for name, value, ref in enumerate_sig_fields(reader, filled_status=True):
        obj = value.get_object()
        try:
            SigSeedSubFilter(obj.get("/SubFilter"))
        except ValueError:
            sig_field = ref.get_object()
            found.append(_Unreadable(name, sig_field, obj, _revision(reader, ref, sig_field, generic),
                                     empty=False))
            continue
        try:
            sig = EmbeddedPdfSignature(reader, ref, name)
            sig.signer_cert
        except (ValueError, TypeError, KeyError):
            contents = extract_contents(obj)
            sig_field = ref.get_object()
            sig = _Unreadable(name, sig_field, obj, _revision(reader, ref, sig_field, generic),
                              empty=not contents.strip(b"\x00"))
        found.append(sig)
    return sorted(found, key=lambda s: s.signed_revision)


def _revision(reader, ref, sig_field, generic) -> int:
    with suppress(Exception):
        raw = sig_field.raw_get("/V")
        r = raw.reference if isinstance(raw, generic.IndirectObject) else ref.reference
        return reader.xrefs.get_last_change(r)
    return 0


def _lock(sig) -> str | None:
    """Why this (signed) signature forbids adding ours, or None.

    /P 1 anywhere (field /Lock, FieldMDP or DocMDP reference) blocks.
    Beyond it, a conservative rule: any /Lock on a signed field blocks until
    a real example has been checked in Acrobat. Where the spec is permissive
    and Acrobat is conservative, match Acrobat."""
    sig_field = getattr(sig, "sig_field", None)
    sig_object = getattr(sig, "sig_object", None)
    with suppress(Exception):
        for ref in sig_object["/Reference"]:
            with suppress(Exception):
                ref = ref.get_object()
                method = ref["/TransformMethod"]
                if method in ("/DocMDP", "/FieldMDP") and ref["/TransformParams"]["/P"] == 1:
                    return "certified" if method == "/DocMDP" else "no_changes"
    with suppress(Exception):
        lock = sig_field["/Lock"]
        with suppress(Exception):
            if lock["/P"] == 1:
                return "no_changes"
        return "field_lock"
    return None


_LOCK_TEXT = {
    "certified": "Dokument je sertifikovan tako da ne dozvoljava izmene "
                 "(polje {field}); potpisivanje bi poništilo postojeći potpis.",
    "no_changes": "Dokument je zaključan posle potpisivanja (polje {field}), "
                  "pa novi potpis ne može da se doda.",
    "field_lock": "Potpis u polju {field} zaključava polja obrasca (/Lock). Dok ne "
                  "proverimo u Acrobat-u da novi potpis ostaje ispravan, aplikacija "
                  "ovakav dokument ne potpisuje.",
}
_LOCK_ADVICE = ("Ako dokument treba još neko da potpiše, zatražite od potpisnika koji ga je "
                "zaključao da ponovo potpiše verziju bez zaključavanja (u Adobe Acrobat-u ne "
                "označavati „Lock document after signing“).")

_TRUST_TEXT = {
    "NO_CERTIFICATE_CHAIN_FOUND": "izdavalac sertifikata nije na listi pouzdanih izdavalaca{snap}",
    "OUT_OF_BOUNDS_NO_POE": "sertifikat potpisnika je istekao, a potpis nema vremenski žig koji "
                            "bi dokazao da je nastao dok je sertifikat važio",
    "EXPIRED": "sertifikat potpisnika je istekao",
    "NOT_YET_VALID": "sertifikat potpisnika još ne važi",
    "CHAIN_CONSTRAINTS_FAILURE": "sertifikat nije namenjen potpisivanju",
    "REVOKED_NO_POE": "sertifikat potpisnika je opozvan",
    "CRYPTO_CONSTRAINTS_FAILURE_NO_POE": "potpis koristi algoritam koji se više ne smatra bezbednim",
}


def _validation_context(trust: TrustStore):
    from pyhanko_certvalidator import ValidationContext
    from pyhanko_certvalidator.policy_decl import DisallowWeakAlgorithmsPolicy

    return ValidationContext(
        trust_roots=trust.roots, allow_fetching=False, revocation_mode="soft-fail",
        # SHA-1 is still allowed: older Acrobat signatures use it.
        algorithm_usage_policy=DisallowWeakAlgorithmsPolicy(weak_hash_algos=frozenset({"md2", "md5"})),
    )


def _check_signature(sig, vc, trust: TrustStore, last: bool) -> SignatureReport:
    from asn1crypto import core
    from pyhanko.sign.diff_analysis import ModificationLevel
    from pyhanko.sign.validation.errors import SignatureValidationError
    from pyhanko.sign.validation import KeyUsageConstraints, validate_pdf_signature
    from pyhanko.sign.validation.status import SignatureCoverageLevel

    lock = _lock(sig)
    if isinstance(sig, _Unreadable):
        return SignatureReport(sig.field_name, BROKEN,
                               "polje potpisa je prazno" if sig.empty
                               else "podaci potpisa ne mogu da se pročitaju",
                               subfilter=str(sig.sig_object.get("/SubFilter")), lock=lock, last=last)

    cert = sig.signer_cert
    cn = _cn(cert.subject)
    rep = SignatureReport(
        sig.field_name, OK, "", signer=stamp.display_name(cn) if cn else None, signer_cn=cn,
        issuer=_cn(cert.issuer), subfilter=str(sig.sig_object.get("/SubFilter")).lstrip("/"),
        auth_key=is_auth_key(cert), lock=lock, last=last)
    with suppress(Exception):
        rep.claimed_time = sig.self_reported_timestamp.isoformat(timespec="seconds")

    # A signature without signed attributes naming two different hashes
    # makes pyHanko raise (seen from Acrobat Pro 9).
    si = sig.signer_info
    with suppress(Exception):
        if si["signed_attrs"] is core.VOID:
            named = si["signature_algorithm"].hash_algo
            if named != si["digest_algorithm"]["algorithm"].native:
                rep.verdict, rep.reason = BROKEN, "algoritmi u potpisu se ne slažu (stariji program)"
                return rep

    # Key usage is judged separately (auth_key), so the chain verdict
    # answers only "does it chain to a trusted CA".
    either = KeyUsageConstraints(key_usage={"non_repudiation", "digital_signature"})
    try:
        status = validate_pdf_signature(sig, vc, key_usage_settings=either,
                                        diff_policy=_diff_policy())
    except SignatureValidationError as e:
        rep.verdict, rep.reason = BROKEN, f"format potpisa nije podržan ({type(e).__name__})"
        return rep
    except Exception as e:   # pyHanko on odd files; never let one signature sink the report
        rep.verdict, rep.reason = BROKEN, f"potpis ne može da se proveri ({type(e).__name__})"
        return rep

    if not status.intact:
        rep.verdict, rep.reason = MODIFIED, "potpisani sadržaj je izmenjen posle potpisivanja"
        return rep
    if not status.valid:
        rep.verdict, rep.reason = BROKEN, "potpis se ne slaže sa sertifikatom"
        return rep
    # Still accepted, as Acrobat does (older signatures use it), but said.
    if getattr(sig, "md_algorithm", None) == "sha1":
        rep.notes.append("potpis koristi SHA-1, algoritam koji se više ne smatra bezbednim")

    # What changed after this signature, for every signature: an earlier
    # one legitimately stops where the next signer's update begins, but the
    # page content must not change in between either.
    if status.coverage != SignatureCoverageLevel.ENTIRE_FILE:
        level, docmdp_ok, resaved = _changes_after(sig, status)
        if resaved:
            rep.notes.append("fajl je posle potpisa ponovo sačuvan, bez izmena u sadržaju")
        if not docmdp_ok or level is None or level == ModificationLevel.OTHER:
            rep.verdict, rep.reason = MODIFIED, ("dokument je menjan posle poslednjeg potpisa" if last
                                                 else "dokument je menjan posle ovog potpisa")
            return rep
        if last and level == ModificationLevel.ANNOTATIONS:
            rep.notes.append("posle potpisa su dodate napomene (komentari)")
        elif last and level == ModificationLevel.FORM_FILLING:
            rep.notes.append("posle potpisa su popunjavana polja obrasca")

    if status.trusted:
        anchor = None
        with suppress(Exception):
            anchor = _cn(status.validation_path.trust_anchor.certificate.subject)
        rep.reason = "lanac sertifikata vodi do pouzdanog izdavaoca" + (f" {anchor}" if anchor else "")
        return rep
    rep.verdict = UNKNOWN
    code = status.trust_problem_indic.name if status.trust_problem_indic else "UNTRUSTED"
    snap = f" (stanje liste: {trust.snapshot})" if trust.snapshot else ""
    country = None
    with suppress(Exception):
        country = cert.issuer.native.get("country_name")
    if code == "NO_CERTIFICATE_CHAIN_FOUND" and country and country != "RS":
        # Seen: a Serbian university signing with a Halcom d.d. (Slovenia)
        # certificate. A foreign provider is outside the Serbian list.
        rep.reason = (f"izdavalac sertifikata je iz druge države ({country}), a proverava se "
                      f"samo prema srpskoj listi pouzdanih izdavalaca{snap}")
    else:
        rep.reason = _TRUST_TEXT.get(code, "lanac sertifikata nije moguće potvrditi ({code})").format(
            snap=snap, code=code)
    return rep


def _changes_after(sig, status):
    """(modification level, docmdp_ok, resaved) for what follows a signature.

    pyHanko's own answer is used, except where it does not look past the
    signed bytes at all: it calls the coverage merely contiguous, and the
    changes after it suspicious, whenever it picks the wrong revision as
    the signed one. Two shapes in real files do that:

    - Linearized files (all three 2025 reference contracts). Their first
      revision has two xref sections, the main one listed first, so
      pyHanko takes the signed revision to end where it does not.
    - Hybrid re-saves (seen 2026-12, a contract signed with an EID RS Sign
      certificate). The signing software wrote an xref stream inside the
      signed bytes, then appended an empty hybrid section pointing to it;
      pyHanko takes that section for the signing revision.

    Here the signed revision is found from the bytes instead: the last one
    whose xref section lies inside them. Revisions right after it that
    change nothing are skipped (`resaved`); pyHanko's diff analysis then
    judges everything from there to the end of the file."""
    from pyhanko.sign.diff_analysis import (DiffResult, ModificationLevel,
                                            SuspiciousModification)
    from pyhanko.sign.validation.status import SignatureCoverageLevel

    level, docmdp_ok = getattr(status, "modification_level", None), status.docmdp_ok
    if status.coverage != SignatureCoverageLevel.CONTIGUOUS_BLOCK_FROM_START:
        return level, docmdp_ok, False
    base = _signed_revision(sig)
    if base is None:
        return level, docmdp_ok, False
    total = sig.reader.xrefs.total_revisions
    k = base
    while k + 1 < total and _changes_nothing(sig, base, k + 1):
        k += 1
    if k == total - 1:
        return ModificationLevel.NONE, True, k > base
    try:
        diff = _diff_policy().review_file(sig.reader, k, field_mdp_spec=sig.fieldmdp,
                                          doc_mdp=sig.docmdp_level)
    except Exception:
        return None, False, k > base
    level = diff.modification_level if isinstance(diff, DiffResult) else ModificationLevel.OTHER
    docmdp = sig.docmdp_level
    docmdp_ok = not (level == ModificationLevel.OTHER
                     or isinstance(diff, SuspiciousModification)
                     or (docmdp is not None and level.value > docmdp.value))
    return level, docmdp_ok, k > base


def _same(a, b) -> bool:
    """Two raw PDF values from different revisions are the same value
    (an indirect reference compared by object and generation number)."""
    from pyhanko.pdf_utils import generic

    if isinstance(a, generic.IndirectObject) or isinstance(b, generic.IndirectObject):
        return (isinstance(a, generic.IndirectObject) and isinstance(b, generic.IndirectObject)
                and (a.idnum, a.generation) == (b.idnum, b.generation))
    if isinstance(a, dict) or isinstance(b, dict):
        return (isinstance(a, dict) and isinstance(b, dict) and a.keys() == b.keys()
                and all(_same(a.raw_get(k), b.raw_get(k)) for k in a))
    if isinstance(a, list) or isinstance(b, list):
        return (isinstance(a, list) and isinstance(b, list) and len(a) == len(b)
                and all(_same(x, y) for x, y in zip(a, b)))
    return a == b


def _locks_added(old, new) -> list:
    """(action, field names) of each field lock that comes into force in
    `new`: a signature field signed in `new` but not in `old`, with a /Lock
    dictionary or a FieldMDP reference in its signature."""
    from pyhanko.pdf_utils import generic

    out = []
    with suppress(Exception):
        for ref in new.root["/AcroForm"]["/Fields"]:
            with suppress(Exception):
                fld = ref.get_object()
                if fld.get("/FT") != "/Sig" or "/V" not in fld:
                    continue
                with suppress(Exception):
                    before = old(ref.reference)
                    if isinstance(before, generic.DictionaryObject) and "/V" in before:
                        continue          # signed already: not a new lock
                specs = []
                with suppress(Exception):
                    specs.append(fld["/Lock"])
                with suppress(Exception):
                    for sigref in fld["/V"]["/Reference"]:
                        with suppress(Exception):
                            if sigref["/TransformMethod"] == "/FieldMDP":
                                specs.append(sigref["/TransformParams"])
                for spec in specs:
                    with suppress(Exception):
                        out.append((spec["/Action"], {str(n) for n in spec.get("/Fields", [])}))
    return out


class _AcrobatLockReadOnly:
    """A diff rule for one harmless change Acrobat makes.

    With "Lock document after signing", Acrobat sets the ReadOnly flag
    (/Ff bit 1) on the signature fields already signed, in the revision of
    the locking signature. pyHanko allows that change on the field's own
    path, but not on other paths to the same object, such as a link
    annotation whose destination is the page that lists the field; then it
    calls the update unexplained and the earlier signature looked
    "modified" (seen 2026-12-16, two signatures from Acrobat).

    Approved everywhere, and only when all of these hold: the object is a
    signature field, a top-level one, already signed in the older revision;
    the only change is ReadOnly being set (other /Ff bits and every other
    key unchanged); and a signature signed in the newer revision locks
    fields with /All, or with /Include naming it, or /Exclude not naming it.
    Anything else stays with pyHanko's own rules."""

    def apply_qualified(self, old, new):
        from pyhanko.pdf_utils import generic
        from pyhanko.sign.diff_analysis import ModificationLevel, ReferenceUpdate

        locks = _locks_added(old, new)
        if not locks:
            return
        xrefs = old.reader.xrefs
        for ref in new.explicit_refs_in_revision():
            try:
                if xrefs.get_historical_ref(ref, old.revision) is None:
                    continue
                before, after = old(ref), new(ref)
            except Exception:
                continue
            if not (isinstance(before, generic.DictionaryObject)
                    and isinstance(after, generic.DictionaryObject)):
                continue
            if (before.get("/FT") != "/Sig" or "/V" not in before or "/Parent" in before
                    or "/T" not in before or "/Ff" not in after):
                continue
            rest = set(before.keys()) - {"/Ff"}
            if rest != set(after.keys()) - {"/Ff"}:
                continue
            if not all(_same(before.raw_get(k), after.raw_get(k)) for k in rest):
                continue
            try:
                was, now = int(before.get("/Ff", 0)), int(after["/Ff"])
            except (TypeError, ValueError):
                continue
            if was & 1 or now != was | 1:
                continue
            name = str(before["/T"])
            if any(action == "/All" or (action == "/Include" and name in names)
                   or (action == "/Exclude" and name not in names) for action, names in locks):
                yield ModificationLevel.LTA_UPDATES, ReferenceUpdate(ref)


@lru_cache(maxsize=1)
def _diff_policy():
    """pyHanko's default diff policy plus _AcrobatLockReadOnly."""
    from pyhanko.sign.diff_analysis import DEFAULT_DIFF_POLICY as d, StandardDiffPolicy

    return StandardDiffPolicy(
        global_rules=[*d.global_rules, _AcrobatLockReadOnly()], form_rule=d.form_rule,
        reject_object_freeing=d.reject_object_freeing,
        ignore_orphaned_objects=d.ignore_orphaned_objects,
        ignore_identical_objects=d.ignore_identical_objects)


def _signed_end(sig) -> int:
    byte_range = sig.sig_object["/ByteRange"]
    return int(byte_range[2]) + int(byte_range[3])


def _signed_revision(sig) -> int | None:
    """The revision the signed bytes end with, or None if they do not end
    with a whole one: revisions 0..n start and end inside the signed bytes,
    at least one revision follows, and the startxref just before the end
    of the signed bytes points to revision n."""
    from pyhanko.pdf_utils.reader import process_data_at_eof

    xrefs, end = sig.reader.xrefs, _signed_end(sig)
    info = [xrefs.get_xref_container_info(r) for r in range(xrefs.total_revisions)]
    inside = [r for r, i in enumerate(info) if i.start_location < end]
    if not inside or inside != list(range(len(inside))) or len(inside) == len(info):
        return None
    if any(info[r].end_location > end for r in inside):
        return None
    base = inside[-1]
    stream = sig.reader.stream
    try:
        stream.seek(end)
        if process_data_at_eof(stream) != xrefs.get_startxref_for_revision(base):
            return None
    except Exception:
        return None
    return base


def _changes_nothing(sig, base: int, rev: int) -> bool:
    """True when revision `rev` changes nothing the signature at `base`
    covers: it keeps each object it lists where it was at `base`, frees
    nothing, keeps the trailer's /Root, /Info and /Encrypt, and adds no
    object except an xref stream inside the signed bytes."""
    from pyhanko.pdf_utils import generic

    reader, xrefs, end = sig.reader, sig.reader.xrefs, _signed_end(sig)

    def trailer_refs(r):
        t = reader.trailer.flatten(r)
        out = {}
        for key in ("/Root", "/Info", "/Encrypt"):
            v = t.raw_get(key) if key in t else None
            out[key] = (v.idnum, v.generation) if isinstance(v, generic.IndirectObject) else v
        return out

    if xrefs.refs_freed_in_revision(rev) or trailer_refs(rev) != trailer_refs(base):
        return False
    for ref in xrefs.explicit_refs_in_revision(rev):
        now = xrefs.get_historical_ref(ref, rev)
        if now == xrefs.get_historical_ref(ref, base):
            continue
        if not (isinstance(now, int) and now < end and xrefs.get_introducing_revision(ref) == rev):
            return False
        obj = reader.get_object(ref)
        if not (isinstance(obj, generic.StreamObject) and obj.get("/Type") == "/XRef"):
            return False
    return True


# --------------------------------------------------------------------------
# the file
# --------------------------------------------------------------------------
def _open(path: Path, data: bytes, trust: "TrustStore | None" = None):
    """(reader, None) or (None, Report) for files that cannot be signed.

    Opened strictly, as the worker opens it: a file only a lenient reader
    accepts would fail at signing time, after the PIN. A hybrid-reference
    file that passes is then reopened non-strict, as the worker does too."""
    import io

    from pyhanko.pdf_utils.reader import PdfFileReader

    try:
        reader = PdfFileReader(io.BytesIO(data), strict=True)
    except Exception as strict_error:
        try:
            lenient = PdfFileReader(io.BytesIO(data), strict=False)
            lenient.root
        except Exception:
            return None, Report(path, ERROR, "Fajl nije ispravan PDF ili je oštećen.",
                                "Zatražite originalni fajl od pošiljaoca.")
        return None, _flawed(path, lenient, type(strict_error).__name__, trust)
    if reader.encrypted:
        if _opens_without_password(data):
            return None, Report(path, ENCRYPTED,
                                "Autor dokumenta je ograničio izmene (lozinka vlasnika). Ova verzija "
                                "aplikacije takve dokumente ne potpisuje.",
                                "Potpišite ga u Adobe Acrobat-u ili zatražite verziju bez ograničenja.")
        return None, Report(path, ENCRYPTED, "Dokument je zaštićen lozinkom i ne može da se otvori.",
                            "Zatražite verziju bez lozinke.")
    if reader.xrefs.hybrid_xrefs_present:
        # Strict parsing passed; reopen as the worker does, or pyHanko
        # refuses to validate the signatures in it (worker.open_for_signing).
        reader = PdfFileReader(io.BytesIO(data), strict=False)
    return reader, None


def _flawed(path, lenient, error: str, trust) -> Report:
    """A file only the lenient reader accepts. Never signable (the worker
    opens strictly and would fail after the PIN), but read leniently to say
    what it is (seen 2026-12-16: a contract Acrobat signed and locked, with
    a harmless xref flaw, reported only as a structure error):

    - locked by a signature in it: the usual locked report, flaw noted;
    - other signatures in it: an error, and never the advice to re-save it
      (Save As drops the signatures); ask the sender for a good copy;
    - no signatures: an error, with the advice to re-save it in Acrobat."""
    flaw = f"PDF ima grešku u strukturi ({error}), pa potpis ne bi mogao bezbedno da se doda."
    diag = None
    with suppress(Exception):
        diag = _check_open(path, lenient, trust or default_trust())
    if diag is not None and diag.status == LOCKED:
        diag.message = f"{diag.message} Uz to, PDF ima grešku u strukturi ({error})."
        return diag
    if diag is not None and diag.signatures:
        diag.status, diag.message = ERROR, flaw
        diag.advice = ("Dokument je već potpisan, pa ga nemojte ponovo čuvati (Save As): time se "
                       "gube postojeći potpisi. Zatražite od pošiljaoca ispravno sačuvanu kopiju.")
        return diag
    if diag is None:
        return Report(path, ERROR, flaw,
                      "Ako dokument nije potpisan, otvorite ga u Acrobat-u i sačuvajte kao novi "
                      "fajl (Save As), pa probajte ponovo. Ako je potpisan, zatražite od pošiljaoca "
                      "ispravno sačuvanu kopiju: ponovnim čuvanjem gube se postojeći potpisi.")
    return Report(path, ERROR, flaw, "Otvorite ga u Acrobat-u i sačuvajte kao novi fajl (Save As), "
                  "pa probajte ponovo.", pages=diag.pages, trust_snapshot=diag.trust_snapshot)


def _opens_without_password(data: bytes) -> bool:
    """Encrypted with an empty user password (owner restrictions only)?
    pyHanko 0.37 reports a failed authentication either way; pypdf tells."""
    import io
    from pypdf import PdfReader

    with suppress(Exception):
        return bool(PdfReader(io.BytesIO(data)).decrypt(""))
    return False


def check(path, trust: TrustStore | None = None) -> Report:
    """The preflight report for one file. Never raises for a bad file."""
    path = Path(path)
    trust = trust or default_trust()
    try:
        data = path.read_bytes()
    except OSError as e:
        return Report(path, ERROR, f"Fajl ne može da se pročita: {e.strerror or e}.")
    report = _check_bytes(path, data, trust)
    report.sha256 = hashlib.sha256(data).hexdigest()
    return report


def _check_bytes(path, data, trust) -> Report:
    reader, refused = _open(path, data, trust)
    if refused:
        return refused
    try:
        return _check_open(path, reader, trust)
    except Exception as e:   # a file that parses but breaks pyHanko further in
        return Report(path, ERROR, f"Fajl ne može da se proveri ({type(e).__name__}).",
                      "Zatražite originalni fajl od pošiljaoca.")


def _check_open(path, reader, trust) -> Report:
    report = Report(path, READY, trust_snapshot=trust.snapshot)
    with suppress(Exception):
        report.pages = int(reader.root["/Pages"]["/Count"])
    with suppress(Exception):
        if "/XFA" in reader.root["/AcroForm"]:
            report.notes.append("dokument sadrži XFA obrazac; potpis se možda neće prikazati u "
                                "svim čitačima")

    found = [s for s in _read_signatures(reader)
             if getattr(s, "sig_object", {}).get("/Type", "/Sig") == "/Sig"]
    if not found:
        return report
    vc = _validation_context(trust)
    report.signatures = [_check_signature(s, vc, trust, last=(i == len(found) - 1))
                         for i, s in enumerate(found)]
    report.status = SIGNED_BEFORE

    locked = [s for s in report.signatures if s.lock]
    if locked:
        first = locked[0]
        report.status = LOCKED
        report.message = _LOCK_TEXT[first.lock].format(field=first.field)
        report.advice = _LOCK_ADVICE
        return report
    # Both problems are named when both are there: one never hides the other.
    messages, advice = [], []
    bad = [s for s in report.signatures if s.verdict in (MODIFIED, BROKEN)]
    if bad:
        messages.append(f"{bad[0].verdict_text}: {bad[0].reason} (polje {bad[0].field})."
                        + (f" Takvih potpisa: {len(bad)}." if len(bad) > 1 else ""))
        advice.append("Pre potpisivanja proverite sa pošiljaocem da li je ovo verzija koju je "
                      "potpisao; ako niste sigurni, zatražite originalni potpisani fajl.")
    auth = [s for s in report.signatures if s.auth_key]
    if auth:
        report.status = AUTH_SIGNED
        names = ", ".join(s.signer or s.field for s in auth)
        messages.append(f"Potpisan ključem za autentifikaciju, ne kvalifikovanim ključem za "
                        f"potpisivanje: {names}. Takav potpis nije kvalifikovani elektronski potpis.")
        advice.append("Uobičajeno je da se dokument vrati potpisniku da ga ponovo potpiše "
                      "sertifikatom za potpisivanje (Sign).")
    report.message, report.advice = " ".join(messages), " ".join(advice)
    return report
