"""Integration tests: real worker process, real pyHanko, software key.

These run the whole M1 path (open, one login, batch, finalize, audit) with
the soft backend standing in for the card, including a card "pulled" and a
worker crash mid-batch.

Run: .venv/bin/python -m unittest discover -s tests -v
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from qessign import batch, cli, resources, stamp
from qessign import settings as settingsmod
from tests.helpers import (PIN, PKI, _usage, certification_status, hybrid_pdf, make_pdf,
                           sign_like_eid_rs, validate, visible_rects)

pki = None
_home = None


def setUpModule():
    global pki, _home
    _home = tempfile.TemporaryDirectory()
    os.environ["QESSIGN_TEST_BACKEND"] = "1"
    os.environ["QESSIGN_HOME"] = _home.name
    pki = PKI()


def tearDownModule():
    _home.cleanup()


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)
        self.chain_dir = pki.write_chain_dir(self.d / "chain")
        self.docs = self.d / "docs"
        self.audit = self.d / "audit.jsonl"

    def tearDown(self):
        self._tmp.cleanup()

    def token(self, **config):
        return pki.write_token(self.d / "token", **config)

    def pdfs(self, n, folder=None):
        folder = folder or self.docs
        return [make_pdf(folder / f"doc{i}.pdf", pages=i) for i in range(1, n + 1)]

    def session(self, module, chain_dir=None):
        return batch.SigningSession(module, chain_dir=chain_dir or self.chain_dir,
                                    audit_path=self.audit)

    def leftovers(self, folder=None):
        return list((folder or self.docs).glob("*.qessign-tmp")) + \
            list((folder or self.docs).glob(".*qessign-tmp"))

    def audit_records(self):
        if not self.audit.exists():
            return []
        return [json.loads(line) for line in self.audit.read_text().splitlines()]

    def run_batch(self, module, srcs, stamped=True, **sign_kw):
        jobs = batch.plan(srcs)
        if stamped:
            for j in jobs:
                index, box = stamp.place(j.src, None, None)
                j.stamp = {"page": index, "box": list(box)}
        with self.session(module) as s:
            s.open()
            s.login(PIN)
            result = s.sign(jobs, meta={"reason": "Test"}, font=resources.FONT, **sign_kw)
        return jobs, result


class HappyPath(Base):
    def test_batch_of_three_after_one_login(self):
        srcs = self.pdfs(3)
        jobs, result = self.run_batch(self.token(), srcs)
        self.assertEqual(result, {"signed": 3, "failed": 0, "not_attempted": 0, "skipped": 0, "blocked": 0,
                                  "stop_reason": None})
        for j in jobs:
            v = validate(j.out, pki.root)
            self.assertEqual(v, {"intact": True, "valid": True, "trusted": True,
                                 "coverage": "ENTIRE_FILE", "field": "Potpis1",
                                 "certs": 3, "subfilter": "/ETSI.CAdES.detached"})
            self.assertEqual(j.certs_embedded, 3)
        self.assertEqual(self.leftovers(), [])
        # the sources are untouched
        self.assertEqual(srcs[0].read_bytes(), make_pdf(self.d / "again.pdf", pages=1).read_bytes())

        records = self.audit_records()
        self.assertEqual([r["result"] for r in records], ["signed"] * 3)
        import hashlib
        for r, j in zip(records, jobs):
            self.assertEqual(r["sha256"], hashlib.sha256(j.out.read_bytes()).hexdigest())
            self.assertEqual(r["output"], str(j.out))
            self.assertEqual(r["certificate"]["name"], "ПЕТАР ПЕТРОВИЋ")
            self.assertNotIn("123456789", json.dumps(r, ensure_ascii=False))
            self.assertEqual(r["level"], "B-B")
            self.assertIn("ts", r)
        self.assertNotIn(PIN, self.audit.read_text())

    def test_opened_reports_cert_and_chain_before_any_pin(self):
        with self.session(self.token()) as s:
            ev = s.open()
        self.assertEqual(ev["pin_state"], "normal")
        self.assertEqual(ev["cert"]["display_name"], "ПЕТАР ПЕТРОВИЋ")
        self.assertEqual([c["cn"] for c in ev["chain"]], ["Test Gradjani CA", "Test Root CA"])

    def test_signing_a_signed_file_adds_a_second_field(self):
        first, _ = self.run_batch(self.token(), self.pdfs(1), stamped=False)
        again = batch.plan([first[0].out], suffix="_2x")
        with self.session(self.token()) as s:
            s.open()
            s.login(PIN)
            s.sign(again)
        self.assertEqual(again[0].status, batch.SIGNED)
        v = validate(again[0].out, pki.root)
        self.assertEqual((v["field"], v["intact"], v["valid"]), ("Potpis2", True, True))

    def test_hybrid_reference_files_sign(self):
        # pyHanko refuses hybrid files in strict mode; until 2026-12 that
        # failed after the PIN, though preflight had called them signable.
        srcs = [hybrid_pdf(self.docs / "hybrid.pdf", pages=2),
                sign_like_eid_rs(pki, make_pdf(self.d / "p.pdf", pages=2), self.docs / "eid.pdf")]
        jobs, result = self.run_batch(self.token(), srcs)
        self.assertEqual((result["signed"], result["failed"]), (2, 0))
        for j in jobs:
            v = validate(j.out, pki.root, strict=False)
            self.assertEqual((v["field"], v["intact"], v["valid"], v["trusted"], v["coverage"]),
                             ("Potpis1", True, True, True, "ENTIRE_FILE"))

    def test_certified_document_is_signed_without_the_stamp(self):
        # A certified (DocMDP /P 2 or 3) document may be signed, but a new
        # visible field would make the author's certifying signature read
        # "modified". So the stamp is left out and the app is told.
        from pyhanko.sign.fields import MDPPerm

        plain = make_pdf(self.docs / "plain.pdf")
        srcs = [pki.sign_file(make_pdf(self.d / f"c{p.value}.pdf"), self.docs / f"cert{p.value}.pdf",
                              certify=True, permission=p)
                for p in (MDPPerm.FILL_FORMS, MDPPerm.ANNOTATE)]
        jobs, result = self.run_batch(self.token(), [plain] + srcs)
        self.assertEqual((result["signed"], result["failed"]), (3, 0))
        self.assertEqual([j.stamp_dropped for j in jobs], [False, True, True])
        self.assertTrue(all(j.stamp for j in jobs))        # a stamp was asked for every one
        self.assertEqual(visible_rects(jobs[0].out), [True])
        for j in jobs[1:]:
            self.assertEqual(visible_rects(j.out), [False, False])
            first = certification_status(j.out, pki.root)
            self.assertEqual(first, {"intact": True, "valid": True, "docmdp_ok": True})
            v = validate(j.out, pki.root)
            self.assertEqual((v["field"], v["intact"], v["valid"], v["trusted"], v["coverage"]),
                             ("Potpis1", True, True, True, "ENTIRE_FILE"))

    def test_is_certified_reads_perms_and_signature_references(self):
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
        from pyhanko.sign.fields import MDPPerm

        from qessign.worker import is_certified

        def check(path):
            with open(path, "rb") as f:
                return is_certified(IncrementalPdfFileWriter(f))

        plain = make_pdf(self.d / "plain.pdf")
        approval = pki.sign_file(plain, self.d / "approval.pdf")
        certified = pki.sign_file(plain, self.d / "certified.pdf", certify=True,
                                  permission=MDPPerm.FILL_FORMS)
        self.assertEqual([check(plain), check(approval), check(certified)], [False, False, True])
        # Either mark alone is enough: the /Perms entry, or the signature's DocMDP reference.
        from pyhanko.pdf_utils import generic
        with open(certified, "rb") as f:
            w = IncrementalPdfFileWriter(f)
            w.root["/Perms"] = generic.DictionaryObject()
            w.update_root()
            out = io.BytesIO()
            w.write(out)
        no_perms = self.d / "no_perms.pdf"
        no_perms.write_bytes(out.getvalue())
        self.assertTrue(check(no_perms))

    def test_no_stamp_is_invisible_but_valid(self):
        jobs, result = self.run_batch(self.token(), self.pdfs(1), stamped=False)
        self.assertEqual(result["signed"], 1)
        self.assertTrue(validate(jobs[0].out, pki.root)["valid"])


class Refusals(Base):
    """Everything here must stop without a signature, most without a PIN."""

    def assertCode(self, cm, code):
        self.assertEqual(cm.exception.code, code)

    def test_wrong_pin_is_one_attempt_and_signs_nothing(self):
        with self.session(self.token()) as s:
            s.open()
            with self.assertRaises(batch.SessionError) as cm:
                s.login("0000")
            self.assertCode(cm, "pin_incorrect")
            self.assertEqual(cm.exception.event.get("pin_state"), "normal")

    def test_empty_pin(self):
        with self.session(self.token()) as s:
            s.open()
            with self.assertRaises(batch.SessionError) as cm:
                s.login("")
            self.assertCode(cm, "pin_empty")

    def test_final_try_needs_explicit_confirmation(self):
        with self.session(self.token(pin_state="final_try")) as s:
            s.open()
            with self.assertRaises(batch.SessionError) as cm:
                s.login(PIN)
            self.assertCode(cm, "final_try_unconfirmed")
            s.login(PIN, confirm_final_try=True)

    def test_locked_pin(self):
        with self.session(self.token(pin_state="locked")) as s:
            s.open()
            with self.assertRaises(batch.SessionError) as cm:
                s.login(PIN)
            self.assertCode(cm, "pin_locked")

    def test_auth_only_token_refused_at_open(self):
        with self.session(self.token(signing="auth")) as s:
            with self.assertRaises(batch.SessionError) as cm:
                s.open()
            self.assertCode(cm, "no_qualified_cert")

    def test_expired_certificate_refused_at_open(self):
        expired = pki.leaf("ISTEKAO TEST 1 Sign", _usage(content_commitment=True), valid=(-400, -2))
        with self.session(self.token(pair=expired)) as s:
            with self.assertRaises(batch.SessionError) as cm:
                s.open()
            self.assertCode(cm, "cert_expired")
            self.assertRegex(str(cm.exception), r"expired on \d{4}-\d{2}-\d{2}")

    def test_not_yet_valid_certificate_refused_at_open(self):
        future = pki.leaf("BUDUCI TEST 1 Sign", _usage(content_commitment=True), valid=(3, 400))
        with self.session(self.token(pair=future)) as s:
            with self.assertRaises(batch.SessionError) as cm:
                s.open()
            self.assertCode(cm, "cert_not_yet_valid")

    def test_key_missing_after_login_logs_out(self):
        with self.session(self.token(key_ids=["07"])) as s:
            s.open()
            with self.assertRaises(batch.SessionError) as cm:
                s.login(PIN)
            self.assertCode(cm, "key_not_found")
            with self.assertRaises(batch.SessionError) as cm:
                s.login(PIN)                   # not "already logged in": the worker logged out
            self.assertCode(cm, "not_open")

    def test_certificate_dates_checked_again_at_login_and_signing(self):
        # The app can stay open past the certificate's last day: no PIN is
        # sent, and no signature made, with an expired certificate.
        from qessign import certs as certmod
        from qessign.worker import Worker

        from cryptography.hazmat.primitives.serialization import Encoding
        expired = pki.leaf("ISTEKAO TEST 1 Sign", _usage(content_commitment=True), valid=(-400, -2))
        stale = certmod.describe("signing", b"\x01", expired[1].public_bytes(Encoding.DER))
        module = self.token()
        events = []
        for step in ("login", "sign"):
            w = Worker(lambda ev, **f: events.append(ev))
            w._open({"module": module, "chain_dir": str(self.chain_dir)})
            if step == "sign":
                w._login({"pin": PIN})
            w.cert = stale
            with self.assertRaises(certmod.CertError) as cm:
                if step == "login":
                    w._login({"pin": PIN})
                else:
                    w._sign({"jobs": []})
            self.assertEqual(cm.exception.code, "cert_expired")
            if step == "login":
                self.assertFalse(w.backend.logged_in)      # the PIN was never sent
            else:
                self.assertIsNone(w.backend)               # logged out
            w._close()

    def test_key_asking_for_the_pin_per_signature_refused_after_login(self):
        with self.session(self.token(always_authenticate=True)) as s:
            s.open()
            with self.assertRaises(batch.SessionError) as cm:
                s.login(PIN)
            self.assertCode(cm, "pin_per_signature")
            with self.assertRaises(batch.SessionError) as cm:
                s.login(PIN)                   # logged out again
            self.assertCode(cm, "not_open")

    def test_file_changed_after_its_check_is_not_signed(self):
        import hashlib
        a, b = self.pdfs(2)
        checked = hashlib.sha256(a.read_bytes()).hexdigest()
        make_pdf(a, pages=5)                   # replaced after the check
        jobs = batch.plan([a, b])
        jobs[0].expect = checked
        jobs[1].expect = hashlib.sha256(b.read_bytes()).hexdigest()
        with self.session(self.token()) as s:
            s.open()
            s.login(PIN)
            result = s.sign(jobs)
        self.assertEqual((jobs[0].status, jobs[0].kind), (batch.FAILED, "changed"))
        self.assertFalse(jobs[0].out.exists())
        self.assertEqual(jobs[1].status, batch.SIGNED)          # the batch goes on
        self.assertEqual((result["signed"], result["failed"]), (1, 1))
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(self.audit_records()[0]["result"], batch.FAILED)

    def test_signing_log_readable_by_this_user_only(self):
        from qessign import audit
        log = self.d / "log" / "signing.jsonl"
        audit.append({"x": 1}, log)
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        old = self.d / "old.jsonl"
        old.write_text("")
        old.chmod(0o644)                       # from before the rule
        audit.append({"x": 1}, old)
        self.assertEqual(old.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(old.read_text().splitlines()), 1)

    def test_incomplete_chain_refused_at_open(self):
        empty = self.d / "empty"
        empty.mkdir()
        with self.session(self.token(), chain_dir=empty) as s:
            with self.assertRaises(batch.SessionError) as cm:
                s.open()
            self.assertCode(cm, "chain_incomplete")

    def test_soft_backend_needs_the_test_switch(self):
        env = {k: v for k, v in os.environ.items() if k != "QESSIGN_TEST_BACKEND"}
        with batch.SigningSession(self.token(), chain_dir=self.chain_dir, env=env) as s:
            with self.assertRaises(batch.SessionError) as cm:
                s.open()
            self.assertCode(cm, "soft_backend_disabled")


class Failures(Base):
    def assertStoppedAtSecond(self, jobs, result, reason_part):
        self.assertEqual([j.status for j in jobs],
                         [batch.SIGNED, batch.FAILED, batch.NOT_ATTEMPTED, batch.NOT_ATTEMPTED])
        self.assertEqual(jobs[1].kind, "session")
        self.assertIn(reason_part, result["stop_reason"])
        self.assertTrue(validate(jobs[0].out, pki.root)["valid"])
        for j in jobs[1:]:
            self.assertFalse(j.out.exists(), j.out)
        self.assertEqual(self.leftovers(), [])
        self.assertEqual([r["result"] for r in self.audit_records()],
                         ["signed", "failed", "not_attempted", "not_attempted"])

    def test_card_pulled_mid_batch(self):
        jobs, result = self.run_batch(self.token(fail_on=2), self.pdfs(4))
        self.assertStoppedAtSecond(jobs, result, "session lost")
        self.assertIn("DeviceRemoved", jobs[1].error)
        self.assertIn("card removed", jobs[1].error)

    def test_worker_crash_mid_batch(self):
        jobs, result = self.run_batch(self.token(crash_on=2), self.pdfs(4))
        self.assertStoppedAtSecond(jobs, result, "stopped unexpectedly")

    def test_hung_device_times_out(self):
        jobs, result = self.run_batch(self.token(delay=3), self.pdfs(4),
                                      file_timeout=1)
        self.assertEqual(jobs[0].status, batch.FAILED)
        self.assertEqual(jobs[0].kind, "session")
        self.assertEqual([j.status for j in jobs[1:]], [batch.NOT_ATTEMPTED] * 3)
        self.assertIn("no answer", result["stop_reason"])
        self.assertEqual(self.leftovers(), [])

    def test_bad_file_does_not_stop_the_batch(self):
        srcs = self.pdfs(3)
        srcs[1].write_bytes(b"%PDF-1.7\nthis is not really a pdf\n")
        jobs, result = self.run_batch(self.token(), srcs, stamped=False)
        self.assertEqual([j.status for j in jobs], [batch.SIGNED, batch.FAILED, batch.SIGNED])
        self.assertEqual(jobs[1].kind, "file")
        self.assertIsNone(result["stop_reason"])
        self.assertEqual(self.leftovers(), [])

    def test_cancel_finishes_the_current_file_only(self):
        module = self.token(delay=0.5)
        jobs = batch.plan(self.pdfs(3))
        with self.session(module) as s:
            s.open()
            s.login(PIN)

            def on_event(kind, job):
                if kind == "progress" and job.id == 1:
                    s.cancel()
            result = s.sign(jobs, on_event=on_event)
        self.assertEqual([j.status for j in jobs],
                         [batch.SIGNED, batch.NOT_ATTEMPTED, batch.NOT_ATTEMPTED])
        self.assertEqual(result["stop_reason"], "cancelled")
        self.assertTrue(validate(jobs[0].out, pki.root)["valid"])
        self.assertEqual(self.leftovers(), [])

    def test_same_session_signs_a_second_batch(self):
        module = self.token()
        with self.session(module) as s:
            s.open()
            s.login(PIN)
            a = batch.plan(self.pdfs(2))
            b = batch.plan(self.pdfs(1, self.d / "more"))
            self.assertEqual(s.sign(a)["signed"], 2)
            self.assertEqual(s.sign(b)["signed"], 1)


class CommandLine(Base):
    def cli(self, *argv, pin=PIN, answer=None, tty=True):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("getpass.getpass", return_value=pin) as gp, \
                mock.patch("qessign.cli.interactive", return_value=tty), \
                mock.patch("builtins.input", return_value=answer or ""), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.main(list(map(str, argv)))
                code = 0
            except SystemExit as e:
                code = e.code
        return code, out.getvalue() + err.getvalue(), gp.called

    def test_sign_folder_with_stamp(self):
        self.pdfs(3)
        code, text, asked = self.cli("sign", self.docs, "--module", self.token(),
                                     "--chain-dir", self.chain_dir, "--stamp", "--reason", "Test")
        self.assertEqual(code, 0, text)
        self.assertTrue(asked)
        outs = sorted(self.docs.glob("*_potpisan.pdf"))
        self.assertEqual(len(outs), 3)
        for o in outs:
            self.assertTrue(validate(o, pki.root)["valid"])
        self.assertIn("3 signed, 0 failed", text)
        self.assertNotIn(PIN, text)
        # A second run over the same folder ignores the outputs and asks once.
        code, text, _ = self.cli("sign", self.docs, "--module", self.token(),
                                 "--chain-dir", self.chain_dir, "--on-collision", "skip")
        self.assertEqual(code, 0, text)
        self.assertIn("every file was skipped", text)

    def test_stamp_name_style_from_the_app_and_flags(self):
        self.pdfs(1)
        path = settingsmod.default_path()
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        settingsmod.save(settingsmod.Settings(name_script="latin"), path)
        code, text, _ = self.cli("sign", self.docs, "--module", self.token(),
                                 "--chain-dir", self.chain_dir, "--stamp")
        self.assertEqual(code, 0, text)
        self.assertIn("stamp shows: PETAR PETROVIĆ\n", text)          # the app's choice
        code, text, _ = self.cli("sign", self.docs, "--module", self.token(),
                                 "--chain-dir", self.chain_dir, "--stamp", "--on-collision",
                                 "rename", "--name-script", "original", "--name-case", "title")
        self.assertEqual(code, 0, text)
        self.assertIn("stamp shows: Петар Петровић\n", text)          # flags win

    def test_no_typed_name_on_the_stamp(self):
        self.pdfs(1)
        code, text, asked = self.cli("sign", self.docs, "--module", self.token(),
                                     "--chain-dir", self.chain_dir, "--stamp",
                                     "--signer-name", "Dr ПЕТАР ПЕТРОВИЋ")
        self.assertEqual(code, 2)
        self.assertFalse(asked)
        code, text, asked = self.cli("sign", self.docs, "--module", self.token(),
                                     "--chain-dir", self.chain_dir, "--stamp",
                                     "--name-script", "cyrillic")
        self.assertEqual(code, 2)
        self.assertFalse(asked)

    def test_empty_suffix_never_signs_in_place(self):
        self.pdfs(1)
        code, text, asked = self.cli("sign", self.docs, "--module", self.token(),
                                     "--chain-dir", self.chain_dir, "--suffix", "")
        self.assertEqual(code, 2)
        self.assertFalse(asked)
        self.assertIn("must not be empty", text)
        self.assertEqual(list(self.docs.iterdir()), [self.docs / "doc1.pdf"])

    def test_empty_pin_stops_without_signing(self):
        self.pdfs(1)
        code, text, _ = self.cli("sign", self.docs, "--module", self.token(),
                                 "--chain-dir", self.chain_dir, pin="")
        self.assertEqual(code, 1)
        self.assertEqual(list(self.docs.glob("*_potpisan.pdf")), [])

    def test_final_try_without_da_never_asks_for_pin(self):
        self.pdfs(1)
        code, text, asked = self.cli("sign", self.docs, "--module",
                                     self.token(pin_state="final_try"),
                                     "--chain-dir", self.chain_dir, answer="ne")
        self.assertEqual(code, 2)
        self.assertFalse(asked)
        self.assertIn("no PIN attempt was made", text)

    def test_bad_stamp_page_refused_before_pin(self):
        self.pdfs(2)
        code, text, asked = self.cli("sign", self.docs, "--module", self.token(),
                                     "--chain-dir", self.chain_dir, "--stamp", "--page", "2")
        self.assertEqual(code, 2)
        self.assertFalse(asked)
        self.assertIn("outside 1..1", text)

    def test_no_pin_without_a_terminal(self):
        self.pdfs(1)
        code, text, asked = self.cli("sign", self.docs, "--module", self.token(),
                                     "--chain-dir", self.chain_dir, tty=False)
        self.assertEqual(code, 2)
        self.assertFalse(asked)
        self.assertIn("only be typed in a terminal", text)

    def test_wrong_pin_exit_code_and_message(self):
        self.pdfs(1)
        code, text, _ = self.cli("sign", self.docs, "--module", self.token(),
                                 "--chain-dir", self.chain_dir, pin="0000")
        self.assertEqual(code, 1)
        self.assertIn("NOT retrying", text)
        self.assertNotIn("0000", text)


if __name__ == "__main__":
    unittest.main()
