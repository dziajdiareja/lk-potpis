"""Unit tests: certificate choice, chain, stamp placement, batch planning.

Run: .venv/bin/python -m unittest discover -s tests -v
"""

import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding

from qessign import batch, certs, protocol, resources, stamp
from tests.helpers import PKI, make_pdf

pki = None


def setUpModule():
    global pki
    pki = PKI()


def tc(label, cka_id, cert):
    return certs.describe(label, cka_id, cert.public_bytes(Encoding.DER))


class CertChoice(unittest.TestCase):
    def test_roles(self):
        self.assertEqual(certs.classify(pki.sign_cert), ("qualified signing (nonRepudiation)", True))
        self.assertEqual(certs.classify(pki.auth_cert)[1], False)
        self.assertEqual(certs.classify(pki.intermediate), ("CA certificate", False))

    def test_picks_the_one_nonrepudiation_cert(self):
        got = certs.pick_signing_cert([tc("", b"\x02", pki.auth_cert), tc("", b"\x01", pki.sign_cert)])
        self.assertEqual(got.cka_id, b"\x01")

    def test_refusals(self):
        cases = [
            ([tc("", b"\x02", pki.auth_cert)], None, "no_qualified_cert"),
            ([tc("", b"\x01", pki.sign_cert), tc("", b"\x03", pki.sign_cert)], None, "multiple_qualified"),
            ([tc("", b"\x01", pki.sign_cert), tc("", b"\x02", pki.auth_cert)], b"\x02", "not_qualified"),
            ([tc("", b"\x01", pki.sign_cert)], b"\x09", "unknown_cert_id"),
            ([tc("", b"", pki.sign_cert)], None, "no_cka_id"),
        ]
        for token, cert_id, code in cases:
            with self.subTest(code=code):
                with self.assertRaises(certs.CertError) as cm:
                    certs.pick_signing_cert(token, cert_id)
                self.assertEqual(cm.exception.code, code)

    def test_chain(self):
        chain, missing = certs.build_chain(pki.sign_cert, [pki.root, pki.intermediate])
        self.assertIsNone(missing)
        self.assertEqual([certs.common_name(c) for c in chain], ["Test Gradjani CA", "Test Root CA"])
        chain, missing = certs.build_chain(pki.sign_cert, [pki.intermediate])
        self.assertIsNotNone(missing)

    def test_chain_for_refuses_incomplete(self):
        with tempfile.TemporaryDirectory() as d:
            leaf = tc("", b"\x01", pki.sign_cert)
            with self.assertRaises(certs.CertError) as cm:
                certs.chain_for(leaf, Path(d) / "nope")
            self.assertEqual(cm.exception.code, "no_chain_dir")
            (Path(d) / "int.pem").write_bytes(pki.intermediate.public_bytes(Encoding.PEM))
            with self.assertRaises(certs.CertError) as cm:
                certs.chain_for(leaf, Path(d))
            self.assertEqual(cm.exception.code, "chain_incomplete")
            pki.write_chain_dir(Path(d))
            self.assertEqual(len(certs.chain_for(leaf, Path(d))), 2)

class SigningChain(unittest.TestCase):
    """The CA certificates bundled for signing: citizens' and foreigners'
    ID cards, both under MUP Root CA 4, and Pošta's two qualified
    hierarchies (CA 1 under CA Root, CA 2 under CA Root 2026)."""

    def test_every_bundled_file_parses(self):
        self.assertEqual(len(certs.load_ca_certs(resources.CERTS_DIR)), 7)

    def test_posta_cas_chain_to_their_roots(self):
        cas = certs.load_ca_certs(resources.CERTS_DIR)
        by_cn = {certs.common_name(c): c for c in cas}
        # SHA-256 as published on ca.posta.rs/ca-sertifikati (2026-12-20)
        pinned = {
            "Pošta Srbije CA Root":
                "22a8f899545a367d5983fc48a5d58477b0fc112ca802f27d41c6b90daefabab7",
            "Pošta Srbije CA 1":
                "20ec0db0bc171a06a62a09d23f42c9cc96e83d8c4b9730da44ae831c4aeb6785",
            "Pošta Srbije CA Root 2026":
                "54eb0c2c8752028f57f7d507ee86c8664674e45640eb417f3deb3a2ee23ebde0",
            "Pošta Srbije CA 2":
                "9138f1cf70b0a19a3a55734bc8725a01f8711a1a1850f1ca2f66893d7c622851",
        }
        for cn, fp in pinned.items():
            self.assertEqual(certs.sha256_hex(by_cn[cn]), fp, cn)
        for ca, root in (("Pošta Srbije CA 1", "Pošta Srbije CA Root"),
                         ("Pošta Srbije CA 2", "Pošta Srbije CA Root 2026")):
            chain, missing = certs.build_chain(by_cn[ca], cas)
            self.assertIsNone(missing, ca)
            self.assertEqual(chain, [by_cn[root]], ca)

    def test_both_card_cas_chain_to_the_mup_root(self):
        cas = certs.load_ca_certs(resources.CERTS_DIR)
        by_cn = {c.subject.rfc4514_string().split(",")[0]: c for c in cas}
        root = by_cn["CN=MUP Root CA 4"]
        self.assertTrue(certs.issued_by(root, root))
        for name in ("CN=MUP Gradjani CA 4", "CN=MUP Stranci CA 4"):
            chain, missing = certs.build_chain(by_cn[name], cas)
            self.assertIsNone(missing, name)
            self.assertEqual(chain, [root], name)
        self.assertEqual(certs.sha256_hex(by_cn["CN=MUP Stranci CA 4"]),
                         "923234e9382d75390bf2b67595301e2cfe2bb1650f707f5436bdf652d9f339fc")


class Stamp(unittest.TestCase):
    def test_display_name_drops_id_and_role(self):
        self.assertEqual(stamp.display_name("ПЕТАР ПЕТРОВИЋ 123456789 Sign"), "ПЕТАР ПЕТРОВИЋ")
        self.assertEqual(stamp.display_name("Ana Anić-Marić 1234567890123 Sign"), "Ana Anić-Marić")
        self.assertEqual(stamp.display_name("Sign"), "Sign")

    def test_cyrillic_to_latin(self):
        self.assertEqual(stamp.to_latin("ПЕТАР ПЕТРОВИЋ"), "PETAR PETROVIĆ")
        self.assertEqual(stamp.to_latin("Ђорђе Шћекић Жежељ"), "Đorđe Šćekić Žeželj")
        # Љ Њ Џ: two letters, both capitals only inside a word in capitals
        self.assertEqual(stamp.to_latin("ЉУБИЦА ЊЕГОШ-ЏАКИЋ"), "LJUBICA NJEGOŠ-DŽAKIĆ")
        self.assertEqual(stamp.to_latin("Љубица Његош-Џакић"), "Ljubica Njegoš-Džakić")
        self.assertEqual(stamp.to_latin("Љ ЊЕГОШ"), "LJ NJEGOŠ")
        self.assertEqual(stamp.to_latin("Љ. Његош"), "Lj. Njegoš")
        self.assertEqual(stamp.to_latin("Ana Anić"), "Ana Anić")   # Latin left alone

    def test_title_case(self):
        self.assertEqual(stamp.title_case("ПЕТАР ПЕТРОВИЋ"), "Петар Петровић")
        self.assertEqual(stamp.title_case("LJUBICA NJEGOŠ-DŽAKIĆ"), "Ljubica Njegoš-Džakić")
        self.assertEqual(stamp.title_case("JOHN O'BRIEN"), "John O'Brien")

    def test_name_choices(self):
        cn = "ПЕТАР ПЕТРОВИЋ 123456789 Sign"
        self.assertEqual([(c["script"], c["case"], c["text"]) for c in stamp.name_choices(cn)], [
            ("original", "original", "ПЕТАР ПЕТРОВИЋ"),
            ("original", "title", "Петар Петровић"),
            ("latin", "original", "PETAR PETROVIĆ"),
            ("latin", "title", "Petar Petrović")])
        # a Latin name is never offered in Cyrillic
        self.assertEqual([c["text"] for c in stamp.name_choices("Ana Anić-Marić 1234567890123 Sign")],
                         ["Ana Anić-Marić", "ANA ANIĆ-MARIĆ"])
        self.assertEqual(stamp.styled_name("Ana Anić 1 Sign", "latin", "upper"), "ANA ANIĆ")
        self.assertEqual(stamp.styled_name(cn, "bogus", "bogus"), "ПЕТАР ПЕТРОВИЋ")
        for c in stamp.name_choices(cn):
            self.assertNotIn("123456789", c["text"])

    def test_default_box_bottom_right_of_last_page(self):
        with tempfile.TemporaryDirectory() as d:
            pdf = make_pdf(Path(d) / "a.pdf", pages=3)
            index, box = stamp.place(pdf, None, None)
            self.assertEqual(index, 2)
            self.assertEqual(box, (595 - 36 - 140, 36, 595 - 36, 36 + 71))
            self.assertEqual(stamp.place(pdf, 1, None)[0], 0)

    def test_placement_refusals(self):
        with tempfile.TemporaryDirectory() as d:
            pdf = make_pdf(Path(d) / "a.pdf", pages=2)
            for page, box in ((3, None), (0, None), (1, (500, 10, 700, 80))):
                with self.subTest(page=page, box=box), self.assertRaises(stamp.StampError):
                    stamp.place(pdf, page, box)
            bad = Path(d) / "bad.pdf"
            bad.write_bytes(b"not a pdf")
            with self.assertRaises(stamp.StampError):
                stamp.place(bad, None, None)

    def test_parse_box(self):
        self.assertEqual(stamp.parse_box("10,20,150,91"), (10.0, 20.0, 150.0, 91.0))
        for bad in ("1,2,3", "a,b,c,d", "150,20,10,91"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                stamp.parse_box(bad)

    def test_font_guard(self):
        stamp.check_font(resources.FONT)
        with self.assertRaises(stamp.StampError):
            stamp.check_font(resources.ROOT / "fonts" / "DejaVuSans.ttf")   # 2048 upem
        with self.assertRaises(stamp.StampError):
            stamp.check_font(resources.ROOT / "fonts" / "missing.ttf")


class Planning(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_folder_expansion(self):
        for name in ("b.pdf", "a.PDF", "a_potpisan.pdf", ".hidden.pdf", "notes.txt"):
            (self.d / name).write_bytes(b"x")
        (self.d / "sub").mkdir()
        (self.d / "sub" / "deep.pdf").write_bytes(b"x")
        got = batch.expand_inputs([self.d, self.d / "b.pdf"])
        self.assertEqual([p.name for p in got], ["a.PDF", "b.pdf"])

    def test_outputs(self):
        jobs = batch.plan([self.d / "a.pdf"])
        self.assertEqual(jobs[0].out, self.d / "a_potpisan.pdf")
        jobs = batch.plan([self.d / "a.PDF"], self.d / "out", "_signed")
        self.assertEqual(jobs[0].out, self.d / "out" / "a_signed.PDF")

    def _two_into_one(self):
        (self.d / "x").mkdir()
        (self.d / "y").mkdir()
        (self.d / "out").mkdir()
        (self.d / "out" / "c_potpisan.pdf").write_bytes(b"old")
        return batch.plan([self.d / "x" / "a.pdf", self.d / "y" / "a.pdf", self.d / "c.pdf"],
                          self.d / "out")

    def test_collisions_found(self):
        jobs = self._two_into_one()
        self.assertEqual([j.id for j in batch.collisions(jobs)], [2, 3])

    def test_overwrite_never_lets_two_inputs_share_an_output(self):
        jobs = self._two_into_one()
        batch.apply_collision_policy(jobs, "overwrite")
        self.assertEqual([j.out.name for j in jobs], ["a_potpisan.pdf", "a_potpisan_2.pdf", "c_potpisan.pdf"])
        self.assertEqual([j.overwrite for j in jobs], [False, False, True])

    def test_rename(self):
        jobs = self._two_into_one()
        batch.apply_collision_policy(jobs, "rename")
        self.assertEqual([j.out.name for j in jobs], ["a_potpisan.pdf", "a_potpisan_2.pdf", "c_potpisan_2.pdf"])
        self.assertFalse(any(j.overwrite for j in jobs))

    def test_skip(self):
        jobs = self._two_into_one()
        batch.apply_collision_policy(jobs, "skip")
        self.assertEqual([j.status for j in jobs], [batch.PENDING, batch.SKIPPED, batch.SKIPPED])

    def test_finalize_never_replaces_a_file_that_appeared_later(self):
        job = batch.plan([self.d / "a.pdf"])[0]
        job.out.write_bytes(b"someone else's file")
        job.tmp = self.d / ".tmp"
        job.tmp.write_bytes(b"signed")
        batch._finalize(job)
        self.assertEqual((self.d / "a_potpisan.pdf").read_bytes(), b"someone else's file")
        self.assertEqual(job.out.name, "a_potpisan_2.pdf")
        self.assertEqual(job.out.read_bytes(), b"signed")
        self.assertFalse(job.tmp.exists())


class Protocol(unittest.TestCase):
    def test_round_trip(self):
        msg = {"op": "sign", "jobs": [{"src": "ćirilica ж.pdf"}]}
        line = protocol.encode(msg)
        self.assertTrue(line.endswith("\n"))
        self.assertEqual(line.count("\n"), 1)
        self.assertEqual(protocol.decode(line), msg)
        for bad in ("[1]", "nope"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                protocol.decode(bad)


if __name__ == "__main__":
    unittest.main()
