"""Preflight (M2): what a PDF is, before any PIN.

Documents are built here with pyHanko, the way other people's software
signs them, using the throwaway test PKI. The trust store is the test root
unless a test is about the bundled Serbian store.

Run: .venv/bin/python -m unittest discover -s tests -t . -v
"""

import contextlib
import io
import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pyhanko.sign.fields import MDPPerm

from qessign import batch, cli, preflight, resources
from tests.helpers import (PIN, PKI, QCT_ESEAL, add_empty_locked_field, asn1, change_first_page,
                           encrypted_pdf, free_unused_object, hybrid_pdf, lock_like_acrobat,
                           make_pdf, modify_after_signing, pdf_with_link, point_to_xref_stream,
                           qc_statements, sign_like_eid_rs, tamper)

pki = trust = None
_home = None


def setUpModule():
    global pki, trust, _home
    for name in ("pyhanko", "pyhanko_certvalidator", "pypdf"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    _home = tempfile.TemporaryDirectory()
    os.environ["QESSIGN_TEST_BACKEND"] = "1"
    os.environ["QESSIGN_HOME"] = _home.name
    pki = PKI()
    trust = preflight.TrustStore([asn1(pki.root)], "2026-10-01")


def tearDownModule():
    _home.cleanup()


DIGITAL = dict(digital_signature=True, content_commitment=False, key_encipherment=True,
               data_encipherment=False, key_agreement=False, key_cert_sign=False,
               crl_sign=False, encipher_only=False, decipher_only=False)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)
        self.plain = make_pdf(self.d / "plain.pdf", pages=2)

    def tearDown(self):
        self._tmp.cleanup()

    def signed(self, name="signed.pdf", src=None, **kw):
        return pki.sign_file(src or self.plain, self.d / name, **kw)

    def check(self, path, store=None):
        return preflight.check(path, store or trust)


class Statuses(Base):
    def test_plain_file_is_ready(self):
        r = self.check(self.plain)
        self.assertEqual((r.status, r.label, r.signable, r.needs_ack), ("ready", "Spreman", True, False))
        self.assertEqual(r.pages, 2)
        self.assertEqual(r.signatures, [])

    def test_one_trusted_signature(self):
        r = self.check(self.signed())
        self.assertEqual((r.status, r.label, r.signable), ("signed_before", "1 potpis", True))
        [s] = r.signatures
        self.assertEqual((s.verdict, s.verdict_text, s.last, s.auth_key, s.lock),
                         ("ok", "Ispravan", True, False, None))
        self.assertEqual(s.signer, "ПЕТАР ПЕТРОВИЋ")          # no ID number
        self.assertEqual(s.issuer, "Test Gradjani CA")
        self.assertIn("Test Root CA", s.reason)
        self.assertEqual(s.subfilter, "ETSI.CAdES.detached")

    def test_adbe_pkcs7_reads_as_well(self):
        r = self.check(self.signed(subfilter="adbe"))
        self.assertEqual(r.signatures[0].subfilter, "adbe.pkcs7.detached")
        self.assertEqual(r.signatures[0].verdict, "ok")

    def test_unknown_issuer_is_not_a_failure(self):
        r = self.check(self.signed(), preflight.TrustStore([], "2026-10-01"))
        self.assertTrue(r.signable)
        self.assertEqual(r.label, "1 potpis ⚠")
        s = r.signatures[0]
        self.assertEqual(s.verdict_text, "Nije moguće proveriti")
        self.assertIn("nije na listi", s.reason)
        self.assertIn("2026-10-01", s.reason)
        self.assertEqual(r.message, "")    # not alarming: no document-level message

    def test_countersigned_file_earlier_signature_is_not_flagged(self):
        first = self.signed("one.pdf")
        both = self.signed("two.pdf", src=first, field="Signature2")
        r = self.check(both)
        self.assertEqual(r.label, "2 potpisa")
        self.assertEqual([(s.field, s.verdict, s.last) for s in r.signatures],
                         [("Signature1", "ok", False), ("Signature2", "ok", True)])

    def test_sha1_signature_is_accepted_with_a_note(self):
        r = self.check(self.signed(md="sha1"))
        self.assertEqual(r.signatures[0].verdict, "ok")
        self.assertEqual(r.signatures[0].notes,
                         ["potpis koristi SHA-1, algoritam koji se više ne smatra bezbednim"])
        self.assertEqual(r.label, "1 potpis ⚠")

    def test_auth_key_needs_acknowledgement(self):
        key, cert = pki.auth_key, pki.auth_cert
        r = self.check(self.signed(key=key, cert=cert))
        self.assertEqual((r.status, r.label, r.signable, r.needs_ack),
                         ("auth_signed", "Potpisan AUTH ključem", True, True))
        self.assertTrue(r.signatures[0].auth_key)
        self.assertEqual(r.signatures[0].verdict, "ok")     # the chain itself is fine
        self.assertIn("ПЕТАР ПЕТРОВИЋ", r.message)
        self.assertIn("vrati", r.advice)

    def test_qualified_cert_without_nonrepudiation_is_not_auth(self):
        # Halcom's qualified certificates: digitalSignature only, but
        # QcCompliance + QcType e-signature.
        key, cert = pki.leaf("JOVAN JOVANOVIĆ 1234567890123", DIGITAL, qc=qc_statements())
        r = self.check(self.signed(key=key, cert=cert))
        self.assertEqual(r.status, "signed_before")
        self.assertFalse(r.signatures[0].auth_key)

    def test_seal_cert_without_nonrepudiation_is_auth(self):
        key, cert = pki.leaf("FIRMA DOO", DIGITAL, qc=qc_statements(types=(QCT_ESEAL,)))
        self.assertEqual(self.check(self.signed(key=key, cert=cert)).status, "auth_signed")


class Fingerprint(Base):
    def test_report_carries_the_sha256_of_what_was_checked(self):
        import hashlib
        r = self.check(self.plain)
        self.assertEqual(r.sha256, hashlib.sha256(self.plain.read_bytes()).hexdigest())
        broken = self.d / "broken.pdf"
        broken.write_bytes(b"%PDF-1.7 nothing")
        self.assertEqual(self.check(broken).sha256, hashlib.sha256(b"%PDF-1.7 nothing").hexdigest())


class Locks(Base):
    def assertLocked(self, path, kind, field="Signature1"):
        r = self.check(path)
        self.assertEqual((r.status, r.label, r.signable), ("locked", "Zaključan", False))
        self.assertEqual(r.signatures[-1].lock, kind)
        self.assertIn(field, r.message)
        return r

    def test_acrobat_lock_document_after_signing(self):
        r = self.assertLocked(self.signed(lock_fields=True, permission=MDPPerm.NO_CHANGES), "no_changes")
        self.assertIn("Lock document after signing", r.advice)

    def test_certified_no_changes(self):
        r = self.assertLocked(self.signed(certify=True, permission=MDPPerm.NO_CHANGES), "certified")
        self.assertIn("sertifikovan", r.message)

    def test_certified_allowing_signatures_is_signable(self):
        for perm in (MDPPerm.FILL_FORMS, MDPPerm.ANNOTATE):
            with self.subTest(perm=perm):
                r = self.check(self.signed(f"c{perm.value}.pdf", certify=True, permission=perm))
                self.assertEqual(r.status, "signed_before")

    def test_field_lock_without_p_blocks_until_checked_in_acrobat(self):
        # The conservative rule: a /Lock without /P blocks too.
        self.assertLocked(self.signed(lock_fields=True), "field_lock")

    def test_only_the_locking_signature_counts(self):
        first = self.signed("one.pdf")
        both = self.signed("two.pdf", src=first, field="Zakljucava",
                           lock_fields=True, permission=MDPPerm.NO_CHANGES)
        r = self.assertLocked(both, "no_changes", field="Zakljucava")
        self.assertIsNone(r.signatures[0].lock)

    def test_an_unsigned_locking_field_does_not_lock_yet(self):
        r = self.check(add_empty_locked_field(self.plain, self.d / "field.pdf"))
        self.assertEqual(r.status, "ready")


class AcrobatLock(Base):
    """Acrobat's "Lock document after signing" sets the ReadOnly flag on the
    field already signed. Reachable through a link too, pyHanko called that
    unexplained and the earlier signature looked modified (2026-12-16)."""

    def setUp(self):
        super().setUp()
        self.first = self.signed("one.pdf", src=pdf_with_link(self.d / "link.pdf"), subfilter="adbe")

    def second(self, **kw):
        return self.check(lock_like_acrobat(pki, self.first, self.d / "two.pdf", **kw))

    def test_read_only_flag_from_the_lock_is_not_a_change(self):
        r = self.second()
        self.assertEqual((r.status, r.label), ("locked", "Zaključan"))
        self.assertEqual([(s.verdict, s.lock) for s in r.signatures], [("ok", None), ("ok", "no_changes")])

    def test_same_lock_without_the_flag(self):
        r = self.second(read_only=False)
        self.assertEqual([s.verdict for s in r.signatures], ["ok", "ok"])

    def test_any_other_change_to_the_signed_field_is_still_flagged(self):
        from pyhanko.pdf_utils import generic

        def move(fld):
            fld["/Rect"] = generic.ArrayObject(generic.FloatObject(v) for v in (10, 10, 60, 30))

        r = self.second(change=move)
        self.assertEqual(r.signatures[0].verdict, "modified")
        self.assertIn("posle ovog potpisa", r.signatures[0].reason)

    def test_flag_without_a_lock_is_still_flagged(self):
        r = self.second(lock="none")
        self.assertEqual(r.signatures[0].verdict, "modified")

    def test_flag_under_a_lock_that_leaves_the_field_out_is_still_flagged(self):
        r = self.second(lock=["Drugo"])
        self.assertEqual(r.signatures[0].verdict, "modified")


class StructureFlaw(Base):
    """pyHanko's strict reader refuses the file; signing it stays refused,
    but a lenient read says what it is (2026-12-16: a contract Acrobat had
    signed and locked was shown only as a structure error)."""

    def setUp(self):
        super().setUp()
        self.flawed = free_unused_object(self.plain, self.d / "flawed.pdf")

    def test_unsigned_file_suggests_saving_it_again(self):
        r = self.check(self.flawed)
        self.assertEqual((r.status, r.label, r.signable), ("error", "Greška", False))
        self.assertIn("PdfStrictReadError", r.message)
        self.assertIn("Save As", r.advice)

    def test_signed_file_never_suggests_saving_it_again(self):
        r = self.check(self.signed(src=self.flawed, strict=False))
        self.assertEqual((r.status, r.label, r.signable), ("error", "Greška", False))
        self.assertEqual([s.verdict for s in r.signatures], ["ok"])
        self.assertIn("nemojte ponovo čuvati", r.advice)
        self.assertIn("pošiljaoca", r.advice)
        self.assertNotIn("sačuvajte kao novi fajl", r.advice)

    def test_locked_file_is_reported_locked(self):
        r = self.check(self.signed(src=self.flawed, strict=False, lock_fields=True,
                                   permission=MDPPerm.NO_CHANGES))
        self.assertEqual((r.status, r.label, r.signable), ("locked", "Zaključan", False))
        self.assertEqual(r.signatures[-1].lock, "no_changes")
        self.assertIn("zaključan", r.message)
        self.assertIn("Uz to, PDF ima grešku u strukturi (PdfStrictReadError).", r.message)
        self.assertIn("Lock document after signing", r.advice)


class Damage(Base):
    def test_tampered_signed_bytes(self):
        r = self.check(tamper(self.signed()))
        s = r.signatures[0]
        self.assertEqual((s.verdict, s.verdict_text), ("modified", "Dokument je izmenjen nakon potpisivanja"))
        # Signable, but only after an explicit yes, like an AUTH-signed file.
        self.assertEqual((r.signable, r.needs_ack, r.alarm), (True, True, True))
        self.assertEqual(r.label, "Izmenjen posle potpisa")
        self.assertIn("izmenjen", r.message)
        self.assertIn("pošiljaocem", r.advice)

    def test_changed_after_last_signature(self):
        r = self.check(modify_after_signing(self.signed(), self.d / "changed.pdf"))
        self.assertEqual(r.signatures[0].verdict, "modified")
        self.assertIn("posle poslednjeg potpisa", r.signatures[0].reason)
        self.assertEqual((r.label, r.needs_ack), ("Izmenjen posle potpisa", True))

    def test_signature_that_does_not_match_its_certificate(self):
        # Signed with the AUTH key but carrying the signing certificate.
        r = self.check(self.signed(key=pki.auth_key))
        self.assertEqual(r.signatures[0].verdict, "broken")
        self.assertEqual((r.label, r.needs_ack, r.signable), ("Neispravan potpis", True, True))

    def test_auth_key_and_a_change_are_both_named(self):
        auth = self.signed("auth.pdf", key=pki.auth_key, cert=pki.auth_cert)
        r = self.check(modify_after_signing(auth, self.d / "changed.pdf"))
        self.assertEqual((r.status, r.label, r.needs_ack),
                         ("auth_signed", "Izmenjen posle potpisa", True))
        self.assertIn("menjan posle poslednjeg potpisa", r.message)
        self.assertIn("autentifikaciju", r.message)
        self.assertIn("pošiljaocem", r.advice)
        self.assertIn("vrati", r.advice)


class BetweenSignatures(Base):
    """Changes made after an earlier signature, before a later one: the
    later signer signed the changed document, but the earlier signature no
    longer covers what the pages show."""

    def test_page_changed_before_the_countersignature(self):
        first = self.signed("one.pdf")
        changed = change_first_page(first, self.d / "changed.pdf")
        r = self.check(self.signed("two.pdf", src=changed, field="Signature2", strict=False))
        self.assertEqual((r.signatures[0].verdict, r.signatures[0].reason),
                         ("modified", "dokument je menjan posle ovog potpisa"))
        self.assertEqual(r.signatures[1].verdict, "ok")
        self.assertEqual((r.label, r.needs_ack), ("Izmenjen posle potpisa", True))

    def test_catalog_edited_before_the_countersignature(self):
        changed = modify_after_signing(self.signed("one.pdf"), self.d / "changed.pdf")
        r = self.check(self.signed("two.pdf", src=changed, field="Signature2"))
        self.assertEqual([s.verdict for s in r.signatures], ["modified", "ok"])

    def test_resaved_signature_then_countersigned(self):
        # The 2026 EID RS contract after the app's own signature.
        eid = sign_like_eid_rs(pki, self.plain, self.d / "eid.pdf")
        r = self.check(self.signed("two.pdf", src=eid, field="Signature2", strict=False))
        self.assertEqual([(s.verdict, s.notes) for s in r.signatures],
                         [("ok", [Hybrid.RESAVED]), ("ok", [])])
        self.assertFalse(r.needs_ack)

    def test_page_changed_after_a_resave_still_counts(self):
        eid = sign_like_eid_rs(pki, self.plain, self.d / "eid.pdf")
        changed = change_first_page(eid, self.d / "changed.pdf")
        r = self.check(self.signed("two.pdf", src=changed, field="Signature2", strict=False))
        self.assertEqual([s.verdict for s in r.signatures], ["modified", "ok"])

    def test_user_password(self):
        r = self.check(encrypted_pdf(self.d / "pw.pdf", user="tajna"))
        self.assertEqual((r.status, r.label, r.signable), ("encrypted", "Zaštićen lozinkom", False))
        self.assertIn("lozinkom", r.message)

    def test_owner_password_restrictions(self):
        r = self.check(encrypted_pdf(self.d / "own.pdf", user="", permissions=0b1111_0000_0100))
        self.assertEqual((r.status, r.signable), ("encrypted", False))
        self.assertIn("ograničio izmene", r.message)

    def test_not_a_pdf(self):
        bad = self.d / "bad.pdf"
        bad.write_bytes(b"this is not a pdf at all")
        r = self.check(bad)
        self.assertEqual((r.status, r.label, r.signable), ("error", "Greška", False))

    def test_broken_xref(self):
        data = self.plain.read_bytes()
        cut = data.rindex(b"startxref")
        broken = self.d / "xref.pdf"
        broken.write_bytes(data[:cut] + b"startxref\n999999\n%%EOF\n")
        r = self.check(broken)
        self.assertEqual(r.status, "error")
        self.assertFalse(r.signable)

    def test_missing_file(self):
        self.assertEqual(self.check(self.d / "nope.pdf").status, "error")


class Hybrid(Base):
    """Hybrid-reference files: an xref table whose trailer also points to an
    xref stream. Seen 2026-12 on a contract signed with an EID RS Sign
    certificate, which the app called an unsupported signature format; the
    shape is rebuilt in helpers.sign_like_eid_rs."""

    RESAVED = "fajl je posle potpisa ponovo sačuvan, bez izmena u sadržaju"

    def test_unsigned_hybrid_file_is_ready(self):
        r = self.check(hybrid_pdf(self.d / "h.pdf", pages=2))
        self.assertEqual((r.status, r.signable, r.pages, r.notes), ("ready", True, 2, []))

    def test_signature_resaved_without_changes_is_valid(self):
        r = self.check(sign_like_eid_rs(pki, self.plain, self.d / "eid.pdf"))
        [s] = r.signatures
        self.assertEqual((s.verdict, s.last), ("ok", True))
        self.assertIn("Test Root CA", s.reason)
        self.assertEqual(s.notes, [self.RESAVED])
        self.assertEqual((r.status, r.signable, r.label), ("signed_before", True, "1 potpis ⚠"))

    def test_resave_that_brings_back_an_old_page_is_a_change(self):
        r = self.check(sign_like_eid_rs(pki, self.plain, self.d / "eid.pdf", stale_page=True))
        s = r.signatures[0]
        self.assertEqual(s.verdict, "modified")
        self.assertIn("posle poslednjeg potpisa", s.reason)

    def test_signature_made_on_a_hybrid_file(self):
        signed = pki.sign_file(hybrid_pdf(self.d / "h.pdf"), self.d / "hs.pdf", strict=False)
        [s] = self.check(signed).signatures
        self.assertEqual((s.verdict, s.notes), ("ok", []))

    def test_plain_empty_update_after_signing(self):
        r = self.check(point_to_xref_stream(self.signed(), self.d / "empty.pdf", None))
        self.assertEqual(r.signatures[0].verdict, "ok")

    def test_real_changes_after_signing_still_count(self):
        r = self.check(modify_after_signing(sign_like_eid_rs(pki, self.plain, self.d / "eid.pdf"),
                                            self.d / "changed.pdf"))
        self.assertEqual(r.signatures[0].verdict, "modified")


class Labels(unittest.TestCase):
    def test_serbian_plural(self):
        sig = preflight.SignatureReport("f", "ok", "")
        for n, label in ((1, "1 potpis"), (2, "2 potpisa"), (5, "5 potpisa"),
                         (11, "11 potpisa"), (21, "21 potpis")):
            r = preflight.Report(Path("x.pdf"), "signed_before", signatures=[sig] * n)
            self.assertEqual(r.label, label)


class TrustStores(Base):
    def test_bundled_store_has_the_serbian_list_and_our_chain(self):
        store = preflight.default_trust()
        self.assertEqual(store.snapshot, (resources.TRUST_DIR / "SNAPSHOT").read_text().strip())
        names = {str(r.subject.native.get("common_name")) for r in store.roots}
        self.assertIn("MUP Gradjani CA 4", names)
        self.assertGreaterEqual(len(store.roots), 40)

    def test_user_drop_in_roots_are_read(self):
        folder = resources.user_trust_dir()
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "test.pem").write_bytes(
            pki.root.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.PEM))
        preflight.default_trust.cache_clear()
        try:
            r = preflight.check(self.signed())
            self.assertEqual(r.signatures[0].verdict, "ok")
        finally:
            (folder / "test.pem").unlink()
            preflight.default_trust.cache_clear()

    def test_one_bad_pem_block_does_not_drop_the_rest(self):
        from cryptography.hazmat.primitives.serialization import Encoding
        pem = self.d / "mixed.pem"
        pem.write_bytes(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                        + pki.root.public_bytes(Encoding.PEM))
        self.assertEqual(len(preflight.TrustStore.from_pem_files([pem]).roots), 1)


class EndToEnd(Base):
    """Our own countersignature, through the real worker, keeps the earlier one."""

    def test_countersigning_keeps_the_first_signature_valid(self):
        first = self.signed("theirs.pdf", subfilter="adbe")
        chain = pki.write_chain_dir(self.d / "chain")
        module = pki.write_token(self.d / "token")
        jobs = batch.plan([first])
        with batch.SigningSession(module, chain_dir=chain, audit_path=self.d / "a.jsonl") as s:
            s.open()
            s.login(PIN)
            s.sign(jobs)
        r = self.check(jobs[0].out)
        self.assertEqual([(x.field, x.verdict) for x in r.signatures],
                         [("Signature1", "ok"), ("Potpis1", "ok")])
        self.assertEqual(r.label, "2 potpisa")


class CommandLine(Base):
    def cli(self, *argv, answer=""):
        out = io.StringIO()
        with mock.patch("getpass.getpass", return_value=PIN) as gp, \
                mock.patch("qessign.cli.interactive", return_value=True), \
                mock.patch("builtins.input", return_value=answer), \
                mock.patch("qessign.preflight.default_trust", return_value=trust), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                cli.main(list(map(str, argv)))
                code = 0
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), gp.called

    def folder(self):
        docs = self.d / "docs"
        docs.mkdir()
        make_pdf(docs / "a_plain.pdf")
        pki.sign_file(self.plain, docs / "b_locked.pdf", lock_fields=True, permission=MDPPerm.NO_CHANGES)
        pki.sign_file(self.plain, docs / "c_auth.pdf", key=pki.auth_key, cert=pki.auth_cert)
        return docs

    def sign_args(self, docs, *extra):
        return ("sign", docs, "--module", pki.write_token(self.d / "token"),
                "--chain-dir", pki.write_chain_dir(self.d / "chain"), *extra)

    def test_check_command(self):
        code, text, asked = self.cli("check", self.folder())
        self.assertEqual(code, 0)
        self.assertFalse(asked)
        for label in ("[Spreman]", "[Zaključan]", "[Potpisan AUTH ključem]"):
            self.assertIn(label, text)
        self.assertIn("2 of 3 can be signed (1 only after confirming)", text)

    def test_sign_blocks_locked_and_leaves_out_auth_unless_confirmed(self):
        docs = self.folder()
        code, text, asked = self.cli(*self.sign_args(docs), answer="ne")
        self.assertEqual(code, 1)
        self.assertTrue(asked)
        self.assertEqual(sorted(p.name for p in docs.glob("*_potpisan.pdf")), ["a_plain_potpisan.pdf"])
        self.assertIn("1 cannot be signed", text)
        self.assertIn("left out", text)
        records = [json.loads(l) for l in resources.audit_log_path().read_text().splitlines()]
        self.assertIn("blocked", [r["result"] for r in records])

    def test_sign_includes_auth_signed_after_da(self):
        docs = self.folder()
        code, text, _ = self.cli(*self.sign_args(docs), answer="DA")
        self.assertEqual(sorted(p.name for p in docs.glob("*_potpisan.pdf")),
                         ["a_plain_potpisan.pdf", "c_auth_potpisan.pdf"])

    def changed_folder(self):
        docs = self.d / "docs"
        docs.mkdir()
        make_pdf(docs / "a_plain.pdf")
        modify_after_signing(self.signed(), docs / "b_changed.pdf")
        return docs

    def test_sign_leaves_out_a_changed_document_unless_confirmed(self):
        docs = self.changed_folder()
        code, text, _ = self.cli(*self.sign_args(docs), answer="ne")
        self.assertEqual(sorted(p.name for p in docs.glob("*_potpisan.pdf")), ["a_plain_potpisan.pdf"])
        self.assertIn("changed after it was", text)
        self.assertIn("left out", text)

    def test_sign_includes_a_changed_document_with_the_flag(self):
        docs = self.changed_folder()
        code, text, _ = self.cli(*self.sign_args(docs, "--accept-invalid-signatures"))
        self.assertEqual(sorted(p.name for p in docs.glob("*_potpisan.pdf")),
                         ["a_plain_potpisan.pdf", "b_changed_potpisan.pdf"])
        self.assertIn("--accept-invalid-signatures given", text)

    def test_nothing_signable_never_asks_for_pin(self):
        docs = self.d / "docs"
        docs.mkdir()
        pki.sign_file(self.plain, docs / "locked.pdf", lock_fields=True, permission=MDPPerm.NO_CHANGES)
        code, text, asked = self.cli(*self.sign_args(docs))
        self.assertEqual(code, 1)
        self.assertFalse(asked)
        self.assertIn("no file can be signed", text)


if __name__ == "__main__":
    unittest.main()
