"""The desktop app (M3, M4), driven offscreen through the soft token.

Real worker process, real pyHanko, real preflight; only the card is a key
file. Dialogs are answered by replacing MainWindow._message / _present /
_run_sign_sheet / _ask_text. Each test has its own settings file.

Run: .venv/bin/python -m unittest discover -s tests -t . -v
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import logging
import sys
import tempfile
import time
import unittest
from pathlib import Path

from PySide6.QtCore import QCoreApplication, QPoint, Qt
from PySide6.QtTest import QTest
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QMenu, QMessageBox
from pyhanko.sign.fields import MDPPerm

from qessign import batch, devices, preflight, resources, stamp
from qessign import settings as settingsmod
from qessign.gui import text
from qessign.gui.dialogs import SettingsDialog, SignSheet
from qessign.gui.geometry import PageGeometry
from qessign.gui import guard as guardmod
from qessign.gui.guard import REASON_LOCKED, SessionGuard
from tests.helpers import PIN, PKI, _usage, asn1, make_pdf, modify_after_signing, validate

app = pki = trust = _home = None


def setUpModule():
    global app, pki, trust, _home
    for name in ("pyhanko", "pyhanko_certvalidator", "pypdf"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    _home = tempfile.TemporaryDirectory()
    os.environ["QESSIGN_TEST_BACKEND"] = "1"
    os.environ["QESSIGN_HOME"] = _home.name
    app = QApplication.instance() or QApplication([])
    pki = PKI()
    trust = preflight.TrustStore([asn1(pki.root)], "2026-10-01")


def tearDownModule():
    _home.cleanup()


def pump(cond, timeout=30):
    t0 = time.time()
    while not cond():
        if time.time() - t0 > timeout:
            raise AssertionError("timed out waiting")
        QCoreApplication.processEvents()
        time.sleep(0.01)


class Geometry(unittest.TestCase):
    g = PageGeometry(0, 0, 595, 842, 0.5)

    def test_y_axis_is_flipped(self):
        self.assertEqual(self.g.to_pdf(0, 0), (0, 842))          # image top-left = PDF top-left
        self.assertEqual(self.g.to_pdf(0, 421), (0, 0))          # image bottom = PDF y 0
        self.assertEqual(self.g.to_image(595, 0), (297.5, 421))

    def test_round_trip_through_a_box(self):
        box = (400.0, 36.0, 540.0, 107.0)
        x, y, w, h = self.g.box_to_rect(box)
        self.assertEqual(self.g.rect_to_box(x, y, x + w, y + h), box)
        self.assertEqual(self.g.rect_to_box(x + w, y + h, x, y), box)   # any two corners

    def test_crop_box_offset(self):
        g = PageGeometry(20, 30, 615, 872, 1.0)
        self.assertEqual(g.to_pdf(0, 0), (20, 872))
        self.assertEqual(g.rect_to_box(0, 842, 140, 771), (20.0, 30.0, 160.0, 101.0))

    def test_clamped_to_the_page(self):
        self.assertEqual(self.g.rect_to_box(-50, -50, 20, 20), (0.0, 802.0, 40.0, 842.0))
        x1, y1, x2, y2 = self.g.box_at(297, 420, (140, 71))
        self.assertTrue(0 <= x1 and x2 <= 595 and 0 <= y1 and y2 <= 842)
        self.assertEqual((x2 - x1, y2 - y1), (140, 71))


class Text(unittest.TestCase):
    def test_sign_button_plurals(self):
        for n, label in ((0, "Potpiši"), (1, "Potpiši 1 fajl"), (2, "Potpiši 2 fajla"),
                         (5, "Potpiši 5 fajlova"), (12, "Potpiši 12 fajlova"),
                         (21, "Potpiši 21 fajl"), (22, "Potpiši 22 fajla")):
            self.assertEqual(text.sign_button(n), label)


class FakeNotes:
    """Stands in for macOS's lock announcements."""

    def __init__(self):
        self.listeners = []

    def add(self, method):
        self.listeners.append(method)

    def remove(self, method):
        self.listeners = [m for m in self.listeners if m != method]

    def announce(self):
        for m in list(self.listeners):
            m()


class Guard(unittest.TestCase):
    """When a logged-in session ends on its own, with clocks under test control."""

    def setUp(self):
        self.mono, self.wall, self.lock = 1000.0, 5000.0, False
        self.notes = FakeNotes()
        self.g = SessionGuard(idle_seconds=900, clock=lambda: self.mono, wall=lambda: self.wall,
                              locked=lambda: self.lock, notes=lambda: self.notes)
        self.fired = []
        self.g.expired.connect(self.fired.append)
        self.g.arm()

    def tick(self, seconds, slept=0):
        self.mono += seconds
        self.wall += seconds + slept
        self.g.check()

    def test_quiet_while_in_use(self):
        for _ in range(10):
            self.tick(120)
            self.g.touch()
        self.assertEqual(self.fired, [])

    def test_idle_time(self):
        self.tick(899)
        self.assertEqual(self.fired, [])
        self.tick(2)
        self.assertEqual(self.fired, ["15 minuta bez potpisivanja"])
        self.assertFalse(self.g.armed)
        self.tick(5000)
        self.assertEqual(len(self.fired), 1)                  # once per session

    def test_sleep(self):
        self.tick(5, slept=3600)
        self.assertEqual(self.fired, ["Mac je bio uspavan"])

    def test_a_short_clock_adjustment_is_not_sleep(self):
        self.tick(5, slept=20)
        self.assertEqual(self.fired, [])

    def test_locked_screen(self):
        self.lock = True
        self.tick(5)
        self.assertEqual(self.fired, [REASON_LOCKED])

    def test_disarmed_says_nothing(self):
        self.g.disarm()
        self.lock = True
        self.tick(5000, slept=5000)
        self.notes.announce()
        self.assertEqual(self.fired, [])
        self.assertEqual(self.notes.listeners, [])

    def test_lock_announcement_ends_it_at_once(self):
        # No poll in between: a lock shorter than the poll interval counts too.
        self.notes.announce()
        self.assertEqual(self.fired, [REASON_LOCKED])
        self.assertEqual(self.notes.listeners, [])          # once per session
        self.notes.announce()
        self.assertEqual(len(self.fired), 1)

    def test_armed_again_listens_again(self):
        self.notes.announce()
        self.g.arm()
        self.notes.announce()
        self.assertEqual(self.fired, [REASON_LOCKED, REASON_LOCKED])


@unittest.skipUnless(sys.platform == "darwin", "macOS distributed notifications")
class LockAnnouncement(unittest.TestCase):
    """The real path: a distributed notification through CoreFoundation and
    ctypes. Posted under a test name, so nothing else on the Mac reacts."""

    def test_delivered_on_the_run_loop(self):
        import ctypes

        notes = guardmod._LockNotes(names=())
        name = f"rs.qessign.test.screenIsLocked.{os.getpid()}"
        notes.observe(name)
        heard = []

        class Listener:
            def on(self):
                heard.append(True)

        listener = Listener()
        notes.add(listener.on)
        cf = notes.cf
        cf.CFNotificationCenterPostNotification.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_bool]
        cf.CFRunLoopRunInMode.argtypes = [ctypes.c_void_p, ctypes.c_double, ctypes.c_bool]
        mode = ctypes.c_void_p.in_dll(cf, "kCFRunLoopDefaultMode")
        cf.CFNotificationCenterPostNotification(notes.center, notes.name_ref(name), None, None, True)
        t0 = time.time()
        while not heard and time.time() - t0 < 10:
            cf.CFRunLoopRunInMode(mode, 0.2, True)
        self.assertEqual(heard, [True])
        notes.remove(listener.on)
        del listener                                         # held weakly: gone is gone
        self.assertEqual(notes._listeners, [])


class Window(unittest.TestCase):
    def setUp(self):
        from qessign.gui.window import MainWindow

        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)
        self.docs = self.d / "docs"
        self.docs.mkdir()
        self.chain = pki.write_chain_dir(self.d / "chain")
        self.messages = []
        self.answers = []                  # for _message, in order
        self.sheets = []                   # what each signing sheet showed
        self.sheet_pin = PIN               # typed into the sheet when it asks for one
        self.sheet_ok = True               # False = "Odustani"
        self.final_ack = False             # tick "Razumem" on a final-try sheet
        self.name_choice = None            # pick this name text in the sheet
        self.during_sheet = None           # called while the sheet is open
        self.text_answers = []             # for _ask_text, in order
        self.settings_path = self.d / "settings.json"
        self.window_cls = MainWindow

    def tearDown(self):
        w = getattr(self, "w", None)
        if w is not None and w.isVisible():
            w.close()
        self._tmp.cleanup()

    def open_window(self, wait=True, **token_cfg):
        module = pki.write_token(self.d / "token", **token_cfg)
        dev = devices.Device("MUP CA (lična karta)", module, "Test token", "tests", "soft", "reader")
        w = self.w = self.window_cls(device_provider=lambda: ([dev], []), chain_dir=self.chain,
                                     audit_path=self.d / "audit.jsonl", trust=trust,
                                     settings_path=self.settings_path)
        w._message = self._message
        w._present = self._present
        w._run_sign_sheet = self._run_sign_sheet
        w._ask_text = lambda title, label: self.text_answers.pop(0) if self.text_answers else None
        w.resize(1100, 800)
        w.show()
        if wait:
            pump(lambda: w.opened is not None)
        return w

    def _message(self, icon, title, message, *a, **k):
        self.messages.append((title, message))
        return self.answers.pop(0) if self.answers else QMessageBox.Ok

    def _run_sign_sheet(self, sheet):
        names = ([sheet.name_box.itemText(i) for i in range(sheet.name_box.count())]
                 if sheet.name_box is not None else [])
        self.sheets.append({"needs_pin": sheet.needs_pin, "final_try": sheet.final_try,
                            "names": names, "summary": dict(sheet.summary),
                            "name": sheet.name_box.currentText() if names else None})
        self.last_sheet = sheet
        if sheet.needs_pin:
            sheet.pin_edit.setText(self.sheet_pin)
        if sheet.final_try and self.final_ack:
            sheet.final_cb.setChecked(True)
        if self.name_choice is not None:
            sheet.name_box.setCurrentIndex(names.index(self.name_choice))
        if self.during_sheet is not None:
            self.during_sheet(sheet)
        if self.sheet_ok:
            sheet._accept()
        if sheet.result() != QDialog.Accepted:
            sheet.reject()                     # what "Odustani" does
            return False
        return True

    def stored(self):
        return settingsmod.load(self.settings_path)

    def reopen(self, **token_cfg):
        self.w.close()
        return self.open_window(**token_cfg)

    def _present(self, box):
        self.messages.append((box.text(), box.informativeText()))
        if box.objectName() == "collision":
            return next(b for b in box.buttons() if b.text() == self.collision_choice)
        return None

    def add(self, w, *paths):
        w.add_paths(paths)
        pump(lambda: all(r.report is not None for r in w.rows.values()))

    def row(self, w, name):
        return next(r for r in w.rows.values() if r.path.name == name)

    def click_page(self, w, X, Y):
        g, o = w.view.geometry_info(), w.view.page_origin()
        x, y = g.to_image(X, Y)
        QTest.mouseClick(w.view, Qt.LeftButton, Qt.NoModifier, QPoint(round(x) + o.x(), round(y) + o.y()))

    def drag_page(self, w, a, b):
        g, o = w.view.geometry_info(), w.view.page_origin()
        (x1, y1), (x2, y2) = g.to_image(*a), g.to_image(*b)
        p1, p2 = QPoint(round(x1) + o.x(), round(y1) + o.y()), QPoint(round(x2) + o.x(), round(y2) + o.y())
        QTest.mousePress(w.view, Qt.LeftButton, Qt.NoModifier, p1)
        QTest.mouseMove(w.view, p2)
        QTest.mouseRelease(w.view, Qt.LeftButton, Qt.NoModifier, p2)

    def sign(self, w, pin=PIN):
        self.sheet_pin = pin or ""
        QTest.mouseClick(w.sign_btn, Qt.LeftButton)
        pump(lambda: not w.busy)

    # ---- tests ---------------------------------------------------------
    def test_statuses_and_sign_count(self):
        make_pdf(self.docs / "a.pdf", pages=3)
        make_pdf(self.docs / "b.pdf", pages=2)
        pki.sign_file(make_pdf(self.d / "x.pdf"), self.docs / "c_locked.pdf",
                      lock_fields=True, permission=MDPPerm.NO_CHANGES)
        pki.sign_file(make_pdf(self.d / "y.pdf"), self.docs / "d_auth.pdf",
                      key=pki.auth_key, cert=pki.auth_cert)
        w = self.open_window()
        self.add(w, self.docs)
        labels = {r.path.name: r.item.text(1) for r in w.rows.values()}
        self.assertEqual(labels, {"a.pdf": "Spreman", "b.pdf": "Spreman", "c_locked.pdf": "Zaključan",
                                  "d_auth.pdf": "Potpisan AUTH ključem"})
        self.assertEqual(w.sign_btn.text(), "Potpiši 2 fajla")
        w.files.setCurrentItem(self.row(w, "d_auth.pdf").item)
        self.assertTrue(w.ack_cb.isVisible())
        w.ack_cb.setChecked(True)
        self.assertEqual(w.sign_btn.text(), "Potpiši 3 fajla")
        self.assertIn("Test Gradjani CA", w.cert_label.text())
        self.assertEqual(w.pin_label.text(), "")             # quiet when the PIN state is normal

    def test_click_places_default_box_on_last_page(self):
        make_pdf(self.docs / "a.pdf", pages=3)
        w = self.open_window()
        self.add(w, self.docs)
        self.assertEqual(w.page_index, 2)                    # opens on the last page
        self.assertFalse(w.sign_btn.isEnabled())
        self.assertIn("potpis na strani", w.hint.text())
        self.click_page(w, 400, 200)
        page, (x1, y1, x2, y2) = w.global_place["page"], w.global_place["box"]
        self.assertEqual(page, "last")
        self.assertAlmostEqual(x2 - x1, 140, delta=0.01)
        self.assertAlmostEqual(y2 - y1, 71, delta=0.01)
        self.assertAlmostEqual((x1 + x2) / 2, 400, delta=3)    # centred on the click
        self.assertAlmostEqual((y1 + y2) / 2, 200, delta=3)
        self.assertTrue(w.sign_btn.isEnabled())               # no PIN needed to get this far

    def test_drag_draws_the_box(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        self.add(w, self.docs)
        self.drag_page(w, (100, 300), (300, 200))
        x1, y1, x2, y2 = w.global_place["box"]
        for got, want in ((x1, 100), (y1, 200), (x2, 300), (y2, 300)):
            self.assertAlmostEqual(got, want, delta=3)
        # dragging inside the box moves it, size unchanged
        self.drag_page(w, (200, 250), (250, 150))
        bx1, by1, bx2, by2 = w.global_place["box"]
        self.assertAlmostEqual(bx2 - bx1, x2 - x1, delta=0.5)
        self.assertAlmostEqual(by1, y1 - 100, delta=3)

    def test_sign_folder_end_to_end(self):
        for i in range(3):
            make_pdf(self.docs / f"doc{i}.pdf", pages=2)
        w = self.open_window()
        self.add(w, self.docs)
        self.click_page(w, 450, 100)
        w.details_btn.click()
        w.reason_edit.setText("Test")
        self.sign(w)
        self.assertTrue(w.logged_in)
        sheet = self.sheets[-1]
        self.assertTrue(sheet["needs_pin"])
        self.assertEqual(sheet["summary"]["Svrha / Razlog"], "Test")
        self.assertEqual(sheet["summary"]["Potpis"], "poslednja strana, ista pozicija za sve fajlove")
        self.assertEqual(sheet["summary"]["Potpisani fajlovi"], "pored originala (…_potpisan.pdf)")
        self.assertEqual(self.last_sheet.pin_edit.text(), "")  # cleared as it was sent
        self.assertIn("ne traži PIN", w.pin_label.text())
        title, summary = self.messages[-1]
        self.assertEqual(title, "Potpisivanje završeno")
        self.assertIn("Potpisano: 3", summary)
        for r in w.rows.values():
            self.assertEqual(r.item.text(1), "Potpisan")
            v = validate(r.signed_out, pki.root)
            self.assertTrue(v["valid"] and v["intact"] and v["trusted"])
            # the stamp landed where it was placed, on the last page
            index, box = stamp.place(r.path, None, None)
            self.assertEqual(index, 1)
        self.assertEqual(w.sign_btn.text(), "Potpiši")       # nothing left to sign
        self.assertEqual(list(self.docs.glob("*.qessign-tmp")) + list(self.docs.glob(".*qessign-tmp")), [])

    def test_certified_file_is_signed_without_the_stamp_and_says_so(self):
        make_pdf(self.docs / "a.pdf")
        pki.sign_file(make_pdf(self.d / "c.pdf"), self.docs / "b_certified.pdf",
                      certify=True, permission=MDPPerm.FILL_FORMS)
        w = self.open_window()
        self.add(w, self.docs)
        self.click_page(w, 450, 100)
        self.sign(w)
        plain, cert = self.row(w, "a.pdf"), self.row(w, "b_certified.pdf")
        self.assertEqual(plain.item.text(1), "Potpisan")
        self.assertEqual(cert.item.text(1), "Potpisan (bez vidljivog potpisa)")
        self.assertIn(text.STAMP_DROPPED_WHY, cert.item.toolTip(1))
        w.files.setCurrentItem(cert.item)
        self.assertIn(text.STAMP_DROPPED, w.detail.toHtml().replace("&quot;", '"'))
        title, summary = self.messages[-1]
        self.assertIn("Potpisano: 2", summary)
        self.assertIn(f"• b_certified.pdf: potpisan ({text.STAMP_DROPPED})", summary)
        self.assertNotIn("a.pdf:", summary)

    def test_stamp_box_lands_in_the_pdf(self):
        from pyhanko.pdf_utils.reader import PdfFileReader

        make_pdf(self.docs / "a.pdf", pages=2)
        w = self.open_window()
        self.add(w, self.docs)
        self.drag_page(w, (60, 700), (260, 780))
        placed = w.global_place["box"]
        self.sign(w)
        out = self.row(w, "a.pdf").signed_out
        with open(out, "rb") as f:
            r = PdfFileReader(f)
            field = r.embedded_signatures[0].sig_field
            rect = [float(v) for v in field["/Rect"]]
        self.assertEqual(rect, list(placed))

    def test_second_batch_needs_no_pin(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs / "a.pdf")
        self.sign(w)
        make_pdf(self.docs / "b.pdf")
        self.add(w, self.docs / "b.pdf")
        self.sign(w, pin=None)
        self.assertFalse(self.sheets[-1]["needs_pin"])        # the sheet only confirms
        self.assertIsNotNone(self.row(w, "b.pdf").signed_out)

    def signed_once(self):
        """A window logged in after one batch."""
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs / "a.pdf")
        self.sign(w)
        self.assertTrue(w.logged_in)
        self.assertTrue(w.logout_btn.isVisible())
        self.assertTrue(w.guard.armed)
        make_pdf(self.docs / "b.pdf")
        self.add(w, self.docs / "b.pdf")
        return w

    def test_logout_button_asks_for_the_pin_again(self):
        w = self.signed_once()
        w.logout_btn.click()
        pump(lambda: w.opened is not None)
        self.assertFalse(w.logged_in)
        self.assertFalse(w.logout_btn.isVisible())
        self.assertFalse(w.guard.armed)
        self.assertIn("Odjavljeni ste", w.statusBar().currentMessage())
        self.sign(w)
        self.assertTrue(self.sheets[-1]["needs_pin"])
        self.assertIsNotNone(self.row(w, "b.pdf").signed_out)

    def test_locked_screen_logs_out(self):
        w = self.signed_once()
        w.guard.expired.emit(REASON_LOCKED)
        pump(lambda: w.opened is not None)
        self.assertFalse(w.logged_in)
        self.assertIn(REASON_LOCKED, w.statusBar().currentMessage())
        self.sign(w)
        self.assertTrue(self.sheets[-1]["needs_pin"])

    def test_lock_while_the_sheet_is_open(self):
        # The sheet offered to sign without a PIN; the screen locked before
        # Potpiši. Nothing is sent, and no login error is shown.
        w = self.signed_once()
        closed = []

        def lock(sheet):
            sheet.finished.connect(closed.append)
            w.guard.expired.emit(REASON_LOCKED)
        self.during_sheet = lock
        self.sign(w)
        self.assertFalse(self.sheets[-1]["needs_pin"])
        self.assertEqual(closed[0], QDialog.Rejected)      # the sheet went away
        # (the stand-in for the user then clicks Potpiši anyway: still nothing sent)
        pump(lambda: w.opened is not None)
        self.assertFalse(w.logged_in)
        self.assertIsNone(self.row(w, "b.pdf").signed_out)
        self.assertEqual(self.messages, [m for m in self.messages if "Prijava" not in m[0]])
        self.assertIn(REASON_LOCKED, w.statusBar().currentMessage())
        self.during_sheet = None
        self.sign(w)
        self.assertTrue(self.sheets[-1]["needs_pin"])
        self.assertIsNotNone(self.row(w, "b.pdf").signed_out)

    def test_lock_during_a_batch_logs_out_before_the_summary(self):
        w = self.signed_once()
        at_summary = []
        show = w._show_summary
        w._show_summary = lambda result: (at_summary.append(w.logged_in), show(result))

        def lock_while_busy(sheet):
            w._set_busy(True)                  # as during a batch
            w.guard.expired.emit(REASON_LOCKED)
            self.assertTrue(w.logged_in)       # never cut short
            w._set_busy(False)
        self.during_sheet = lock_while_busy
        self.sign(w)
        self.assertIsNotNone(self.row(w, "b.pdf").signed_out)
        self.assertEqual(at_summary, [False])

    def test_certificate_expired_during_the_session(self):
        w = self.signed_once()
        w._on_batch_done({"signed": 0, "failed": 0, "not_attempted": 1, "skipped": 0,
                          "stop_reason": "cert_expired: the signing certificate expired on 2026-12-10",
                          "session_alive": False})
        self.assertFalse(w.logged_in)
        self.assertIn("istekao", w.cert_label.text())
        self.assertIn("2026-12-10", w.cert_label.text())
        self.assertIn("Važio je do 2026-12-10", self.messages[-1][1])

    def test_key_missing_after_the_pin(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window(key_ids=["07"])
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs / "a.pdf")
        self.sign(w)
        self.assertFalse(w.logged_in)
        self.assertIn("privatni ključ", self.messages[-1][1])
        self.assertIn("privatni ključ", w.cert_label.text())
        self.assertFalse(w.sign_btn.isEnabled())

    def test_file_changed_after_its_check_is_checked_again(self):
        make_pdf(self.docs / "a.pdf", pages=1)
        w = self.open_window()
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs / "a.pdf")
        before = self.row(w, "a.pdf").report.sha256
        make_pdf(self.docs / "a.pdf", pages=4)            # replaced on disk, unseen
        self.sign(w)
        row = self.row(w, "a.pdf")
        self.assertIsNone(row.signed_out)
        self.assertFalse((self.docs / "a_potpisan.pdf").exists())
        self.assertIn(text.FILE_CHANGED, self.messages[-1][1])
        pump(lambda: row.report is not None)
        self.assertNotEqual(row.report.sha256, before)
        self.assertEqual(row.report.pages, 4)
        self.assertIsNone(row.error)
        self.sign(w)                                       # now the new version, seen
        self.assertIsNotNone(row.signed_out)

    def test_key_asking_for_the_pin_per_signature(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window(always_authenticate=True)
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs / "a.pdf")
        self.sign(w)
        self.assertFalse(w.logged_in)
        self.assertIn("PIN pre svakog potpisa", self.messages[-1][1])
        self.assertIsNone(self.row(w, "a.pdf").signed_out)

    def test_about_from_the_menu_and_the_window(self):
        w = self.open_window()
        shown = []
        w.show_about = lambda: shown.append(True)
        about = next(a for m in w.menuBar().findChildren(QMenu) for a in m.actions()
                     if a.menuRole() == QAction.AboutRole)
        about.trigger()
        w.about_link.linkActivated.emit("about")
        self.assertEqual(shown, [True, True])

    def test_quit_right_after_refresh_starts_no_scan(self):
        w = self.signed_once()
        scan = w._scan
        w.refresh_btn.click()
        w.close()
        QTest.qWait(300)
        self.assertIs(w._scan, scan)
        self.w = None

    def test_refresh_opens_the_device_again_and_needs_the_pin(self):
        # A card swapped for another in the same reader uses the same driver:
        # Osveži must never keep the old session (or the old name).
        w = self.signed_once()
        w.refresh_btn.click()
        self.assertFalse(w.logged_in)
        pump(lambda: w.opened is not None and w.refresh_btn.isEnabled())
        self.assertFalse(w.logged_in)
        self.assertIn("Test Gradjani CA", w.cert_label.text())
        self.sign(w)
        self.assertTrue(self.sheets[-1]["needs_pin"])
        self.assertIsNotNone(self.row(w, "b.pdf").signed_out)

    def test_expired_card_refused_before_the_pin(self):
        expired = pki.leaf("ISTEKAO TEST 1 Sign", _usage(content_commitment=True), valid=(-400, -2))
        make_pdf(self.docs / "a.pdf")
        w = self.open_window(wait=False, pair=expired)
        pump(lambda: "istekao" in w.cert_label.text())
        self.assertIn("Važio je do", w.cert_label.text())
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs / "a.pdf")
        self.assertFalse(w.sign_btn.isEnabled())
        self.assertEqual(w.hint.text(), "Uređaj nije spreman.")
        self.assertEqual(self.sheets, [])

    def test_folder_drop_says_what_it_left_out(self):
        make_pdf(self.docs / "a.pdf")
        make_pdf(self.docs / "b_potpisan.pdf")
        w = self.open_window()
        self.add(w, self.docs)
        self.assertEqual([r.path.name for r in w.rows.values()], ["a.pdf"])
        self.assertIn("nije dodato: 1 fajl", w.statusBar().currentMessage())
        self.add(w, self.docs / "b_potpisan.pdf")             # named directly: added
        self.assertEqual(len(w.rows), 2)

    def test_changed_document_waits_for_a_tick_in_red(self):
        make_pdf(self.docs / "a.pdf")
        signed = pki.sign_file(make_pdf(self.d / "x.pdf"), self.d / "x_signed.pdf")
        modify_after_signing(signed, self.docs / "b_changed.pdf")
        w = self.open_window()
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs)
        row = self.row(w, "b_changed.pdf")
        self.assertEqual(row.item.text(1), "Izmenjen posle potpisa")
        self.assertEqual(row.item.foreground(1).color().name(), "#be1e1e")    # red, not amber
        self.assertEqual(w.sign_btn.text(), "Potpiši 1 fajl")
        w.files.setCurrentItem(row.item)
        self.assertTrue(w.ack_cb.isVisible())
        w.ack_cb.setChecked(True)
        self.assertEqual(w.sign_btn.text(), "Potpiši 2 fajla")
        self.assertEqual(row.item.foreground(1).color().name(), "#b46e00")    # ticked: amber

    def test_wrong_pin_one_attempt_field_cleared(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs)
        self.sign(w, pin="0000")
        self.assertFalse(w.logged_in)
        self.assertEqual(self.last_sheet.pin_edit.text(), "")
        self.assertEqual(self.messages[-1][0], "Prijava nije uspela")
        self.assertIn("NE pokušava ponovo", self.messages[-1][1])
        self.assertIsNone(self.row(w, "a.pdf").signed_out)
        self.assertEqual(len(self.sheets), 1)                 # one attempt, no retry
        self.sign(w)                                         # a new click asks again
        self.assertTrue(self.sheets[-1]["needs_pin"])
        self.assertTrue(w.logged_in)

    def test_final_try_declined_never_sends_the_pin(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window(pin_state="final_try")
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs)
        self.assertIn("POSLEDNJI", w.pin_label.text())
        self.sign(w)                                         # "Razumem" not ticked
        self.assertTrue(self.sheets[-1]["final_try"])
        self.assertFalse(w.logged_in)                         # the (right) PIN was never sent
        self.assertEqual(self.last_sheet.pin_edit.text(), "")  # and not kept
        self.final_ack = True
        self.sign(w)
        self.assertTrue(w.logged_in)

    def test_locked_pin_disables_signing(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window(pin_state="locked")
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs)
        self.assertFalse(w.sign_btn.isEnabled())
        self.assertEqual(w.hint.text(), "PIN je blokiran.")
        self.assertIn("BLOKIRAN", w.pin_label.text())

    def test_card_pulled_mid_batch(self):
        for i in range(4):
            make_pdf(self.docs / f"doc{i}.pdf")
        w = self.open_window(fail_on=2)
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs)
        self.sign(w)
        statuses = [self.row(w, f"doc{i}.pdf").item.text(1) for i in range(4)]
        self.assertEqual(statuses, ["Potpisan", "Nije potpisan", "Spreman", "Spreman"])
        self.assertIn("kartica je izvađena", self.messages[-1][1])
        self.assertIsNone(w.opened)                          # session closed
        self.assertFalse(w.logged_in)
        self.assertIn("Osveži", w.cert_label.text())
        self.assertEqual(list(self.docs.glob("doc[123]_potpisan.pdf")), [])

    def test_per_file_placement(self):
        make_pdf(self.docs / "a.pdf")
        make_pdf(self.docs / "b.pdf")
        w = self.open_window()
        self.add(w, self.docs)
        w.same_cb.setChecked(False)
        w.files.setCurrentItem(self.row(w, "a.pdf").item)
        self.click_page(w, 300, 300)
        self.assertFalse(w.sign_btn.isEnabled())              # b.pdf has no box yet
        w.files.setCurrentItem(self.row(w, "b.pdf").item)
        self.click_page(w, 300, 500)
        self.assertTrue(w.sign_btn.isEnabled())
        self.assertNotEqual(self.row(w, "a.pdf").box, self.row(w, "b.pdf").box)

    def test_collision_asks_once(self):
        make_pdf(self.docs / "a.pdf")
        (self.docs / "a_potpisan.pdf").write_bytes(b"older output")
        w = self.open_window()
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs / "a.pdf")
        self.collision_choice = "Sačuvaj kao _2"
        self.sign(w)
        self.assertEqual((self.docs / "a_potpisan.pdf").read_bytes(), b"older output")
        self.assertTrue((self.docs / "a_potpisan_2.pdf").exists())

    def test_rotated_page_refuses_placement(self):
        from pypdf import PdfWriter

        writer = PdfWriter()
        writer.add_blank_page(595, 842).rotate(90)
        with open(self.docs / "rot.pdf", "wb") as f:
            writer.write(f)
        w = self.open_window()
        self.add(w, self.docs)
        self.click_page(w, 300, 300)
        self.assertIsNone(w.global_place["box"])
        with self.assertRaises(stamp.StampError):
            stamp.place(self.docs / "rot.pdf", None, None)

    def test_close_stops_the_worker(self):
        w = self.open_window()
        proc = w.ctl._session.client.proc
        w.close()
        self.assertTrue(w.ctl_thread.isFinished())
        self.assertIsNotNone(proc.poll())

    # ---- the signing sheet and the name on the stamp --------------------
    def test_name_written_as_chosen_and_remembered(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        self.add(w, self.docs / "a.pdf")
        self.click_page(w, 400, 200)
        self.name_choice = "Petar Petrović"
        self.sign(w)
        self.assertEqual(self.sheets[0]["names"], ["ПЕТАР ПЕТРОВИЋ", "Петар Петровић",
                                                   "PETAR PETROVIĆ", "Petar Petrović"])
        self.assertEqual(self.sheets[0]["name"], "ПЕТАР ПЕТРОВИЋ")   # the certificate's form first
        self.assertIsNotNone(self.row(w, "a.pdf").signed_out)
        self.assertEqual(w._last_meta["name_style"], {"script": "latin", "case": "title"})
        self.assertNotIn("signer_name", w._last_meta)          # never a name, only how to write it
        self.assertEqual((self.stored().name_script, self.stored().name_case), ("latin", "title"))
        self.assertEqual(w.view._caption[1], "Petar Petrović")
        self.name_choice = None
        w = self.reopen()
        self.assertEqual(w.view._caption[1], "Petar Petrović")
        make_pdf(self.docs / "b.pdf")
        self.add(w, self.docs / "b.pdf")
        self.click_page(w, 400, 200)
        self.sign(w)
        self.assertEqual(self.sheets[-1]["name"], "Petar Petrović")

    def test_sheet_cancelled_sends_no_pin(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        self.add(w, self.docs)
        self.click_page(w, 400, 200)
        self.sheet_ok = False
        self.sign(w)
        self.assertFalse(w.logged_in)
        self.assertEqual(self.last_sheet.pin_edit.text(), "")
        self.assertIsNone(self.row(w, "a.pdf").signed_out)
        self.assertEqual(self.stored().name_script, "original")

    def test_no_visible_stamp_shows_no_name(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs)
        self.sign(w)
        self.assertEqual(self.sheets[0]["names"], [])
        self.assertIn("nevidljiv", self.sheets[0]["summary"]["Potpis"])
        self.assertNotIn("name_style", w._last_meta)
        self.assertIsNotNone(self.row(w, "a.pdf").signed_out)

    def test_detail_pane_and_signature_options(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        self.assertEqual(w.detail.toPlainText(), "")          # empty: the placeholder explains it
        self.assertIn("koje potpise već sadrži", w.detail.placeholderText())
        self.add(w, self.docs)
        self.assertIn("nema postojećih potpisa", w.detail.toPlainText())
        w.stamp_cb.setChecked(False)
        self.assertFalse(w.same_cb.isEnabled())               # position matters only when visible
        w.stamp_cb.setChecked(True)
        self.assertTrue(w.same_cb.isEnabled())

    def test_timestamp_option_lives_in_settings(self):
        w = self.open_window()
        self.assertFalse(hasattr(w, "tsa_cb"))
        dlg = SettingsDialog(w.settings)
        self.assertFalse(dlg.tsa_cb.isEnabled())

    # ---- M4: templates, output, remembered fields -------------------------
    def test_template_saved_and_applied_after_restart(self):
        from pyhanko.pdf_utils.reader import PdfFileReader

        make_pdf(self.docs / "a.pdf", pages=2)
        w = self.open_window()
        self.add(w, self.docs)
        self.assertFalse(w.save_tpl_btn.isEnabled())         # nothing placed yet
        self.drag_page(w, (60, 700), (260, 780))
        box = [round(v, 2) for v in w.global_place["box"]]
        self.text_answers = ["Ugovor"]
        QTest.mouseClick(w.save_tpl_btn, Qt.LeftButton)
        self.assertEqual(self.stored().templates, [{"name": "Ugovor", "page": "last", "box": box}])
        self.assertEqual(w.template_box.currentText(), "Šablon: Ugovor")
        self.click_page(w, 300, 300)                          # placed by hand: back to manual
        self.assertEqual(w.template_box.currentIndex(), 0)

        w = self.reopen()
        make_pdf(self.docs / "b.pdf", pages=3)
        self.add(w, self.docs / "b.pdf")
        self.assertIsNone(w.global_place["box"])
        w.template_box.activated.emit(w.template_box.findData("Ugovor"))
        self.assertEqual(w.global_place, {"page": "last", "box": tuple(box)})
        self.assertEqual(w.template_box.currentText(), "Šablon: Ugovor")
        self.assertEqual(w.page_index, 2)
        self.sign(w)
        with open(self.row(w, "b.pdf").signed_out, "rb") as f:
            rect = [float(v) for v in PdfFileReader(f).embedded_signatures[0].sig_field["/Rect"]]
        self.assertEqual(rect, box)

    def test_template_name_taken_asks_before_replacing(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        self.add(w, self.docs)
        self.click_page(w, 300, 300)
        self.text_answers = ["T"]
        w._save_template()
        first = self.stored().template("T")["box"]
        self.click_page(w, 300, 600)
        self.text_answers, self.answers = ["T"], [QMessageBox.No]
        w._save_template()
        self.assertEqual(self.messages[-1][0], "Šablon već postoji")
        self.assertEqual(self.stored().template("T")["box"], first)
        self.text_answers, self.answers = ["T"], [QMessageBox.Yes]
        w._save_template()
        self.assertNotEqual(self.stored().template("T")["box"], first)
        self.assertEqual(len(self.stored().templates), 1)

    def test_template_per_file_page_missing(self):
        s = settingsmod.Settings(same_placement=False)
        s.set_template("Druga strana", 1, (100, 100, 240, 171))
        settingsmod.save(s, self.settings_path)
        make_pdf(self.docs / "a.pdf", pages=3)
        make_pdf(self.docs / "b.pdf", pages=1)
        w = self.open_window()
        self.assertFalse(w.same_cb.isChecked())
        self.add(w, self.docs)
        w.files.setCurrentItem(self.row(w, "a.pdf").item)
        w.template_box.activated.emit(1)
        a = self.row(w, "a.pdf")
        self.assertEqual((a.page, a.box, w.page_index), (1, (100.0, 100.0, 240.0, 171.0), 1))
        w.files.setCurrentItem(self.row(w, "b.pdf").item)
        w.template_box.activated.emit(1)
        self.assertEqual(self.messages[-1], ("Šablon", "Ovaj fajl nema stranu 2."))
        self.assertIsNone(self.row(w, "b.pdf").box)

    def test_leaving_shared_placement_keeps_the_last_page(self):
        make_pdf(self.docs / "a.pdf", pages=2)
        make_pdf(self.docs / "b.pdf", pages=3)
        w = self.open_window()
        self.add(w, self.docs)
        self.click_page(w, 400, 200)                          # shared, on the last page
        w.same_cb.setChecked(False)
        w.files.setCurrentItem(self.row(w, "b.pdf").item)
        self.assertEqual(w.page_index, 2)
        self.assertIsNotNone(w._box_here())                   # shown on b's last page
        self.sign(w)
        for name in ("a.pdf", "b.pdf"):
            self.assertIsNotNone(self.row(w, name).signed_out, name)

    def test_output_folder_and_suffix_from_settings(self):
        out = self.d / "out"
        out.mkdir()
        settingsmod.save(settingsmod.Settings(out_dir=str(out), suffix="_signed"), self.settings_path)
        make_pdf(self.docs / "a.pdf")
        make_pdf(self.docs / "old_signed.pdf")               # an earlier output: not offered
        before = (self.docs / "a.pdf").read_bytes()
        w = self.open_window()
        self.assertIn("u out/", w.output_label.text())
        self.assertIn("_signed", w.output_label.text())
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs)
        self.assertEqual([r.path.name for r in w.rows.values()], ["a.pdf"])
        self.sign(w)
        self.assertEqual(self.row(w, "a.pdf").signed_out.resolve(), (out / "a_signed.pdf").resolve())
        self.assertTrue(validate(out / "a_signed.pdf", pki.root)["valid"])
        self.assertEqual((self.docs / "a.pdf").read_bytes(), before)
        self.assertEqual(sorted(p.name for p in self.docs.iterdir()), ["a.pdf", "old_signed.pdf"])

    def test_missing_output_folder_stops_before_the_pin(self):
        settingsmod.save(settingsmod.Settings(out_dir=str(self.d / "gone")), self.settings_path)
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        w.stamp_cb.setChecked(False)
        self.add(w, self.docs)
        self.sign(w)
        self.assertEqual(self.messages[-1][0], "Folder za potpisane fajlove ne postoji")
        self.assertFalse(w.logged_in)
        self.assertEqual(self.sheets, [])                     # stopped before the PIN was asked

    def test_settings_dialog_changes_where_files_go(self):
        out = self.d / "out"
        out.mkdir()
        w = self.open_window()

        def answer(dlg):
            dlg.set_folder(str(out))
            dlg.suffix.setText("_qes")
            dlg._accept()
            return dlg.result() == QDialog.Accepted

        w._run_dialog = answer
        w.open_settings()
        self.assertEqual((self.stored().out_dir, self.stored().suffix), (str(out), "_qes"))
        self.assertIn("_qes", w.output_label.text())

    def test_details_and_toggles_remembered(self):
        make_pdf(self.docs / "a.pdf")
        w = self.open_window()
        self.assertFalse(w.details_open)                      # first run: empty, folded away
        self.assertFalse(w.details.isVisibleTo(w))
        self.assertEqual(w.reason_edit.text(), "")
        w.stamp_cb.setChecked(False)
        w.same_cb.setChecked(False)
        w.details_btn.click()
        self.assertTrue(w.details.isVisibleTo(w))
        w.reason_edit.setText("Ugovor o saradnji")
        w.location_edit.setText("Beograd")
        self.add(w, self.docs)
        self.sign(w)
        w = self.reopen()
        self.assertEqual(w.reason_edit.text(), "")            # belongs to one document only
        self.assertEqual(w.location_edit.text(), "Beograd")
        self.assertTrue(w.details_open)
        self.assertTrue(w.details.isVisibleTo(w))
        self.assertFalse(w.stamp_cb.isChecked())
        self.assertFalse(w.same_cb.isChecked())

    def test_damaged_settings_file_does_not_stop_the_app(self):
        self.settings_path.write_text("{not json", encoding="utf-8")
        w = self.open_window()
        self.assertTrue(w.stamp_cb.isChecked())
        self.assertTrue(self.settings_path.with_name("settings.json.bad").exists())


class Dialogs(unittest.TestCase):
    def test_settings_dialog_refuses_empty_suffix_and_missing_folder(self):
        s = settingsmod.Settings()
        dlg = SettingsDialog(s)
        dlg.suffix.setText("")
        dlg._accept()
        self.assertNotEqual(dlg.result(), QDialog.Accepted)
        self.assertIn("prazan", dlg.problem.text())
        dlg.suffix.setText("_ok")
        dlg.set_folder("/nonexistent/qessign-folder")
        dlg._accept()
        self.assertIn("ne postoji", dlg.problem.text())
        dlg.next_to.setChecked(True)
        dlg._accept()
        self.assertEqual(dlg.result(), QDialog.Accepted)
        r = dlg.result_settings()
        self.assertEqual((r.out_dir, r.suffix), (None, "_ok"))
        self.assertEqual(s.suffix, resources.DEFAULT_SUFFIX)  # works on a copy

    def test_settings_dialog_removes_templates(self):
        s = settingsmod.Settings()
        s.set_template("T", "last", (1, 2, 3, 4))
        dlg = SettingsDialog(s)
        dlg.templates.item(0).setSelected(True)
        dlg._remove_template()
        dlg._accept()
        self.assertEqual(dlg.result_settings().templates, [])
        self.assertEqual(len(s.templates), 1)


    def sheet(self, **kw):
        args = dict(count=2, summary=[("Potpis", "poslednja strana")],
                    cert={"cn": "ПЕТАР ПЕТРОВИЋ 123456789 Sign"}, stamp_on=True,
                    name_style=("original", "original"), needs_pin=True, pin_state="normal")
        args.update(kw)
        return SignSheet(**args)

    def test_about_names_the_maker_and_the_terms(self):
        from qessign import __version__
        from qessign.gui.dialogs import AboutDialog

        dlg = AboutDialog()
        shown = " ".join(l.text() for l in dlg.findChildren(QLabel))
        for part in (__version__, "Nemalena", "https://nemalena.com", "mailto:hello@nemalena.com",
                     "besplatno", "takva kakva jeste", "sopstvenu odgovornost",
                     "Firmama i organizacijama", "nije proizvod MUP"):
            self.assertIn(part, shown)
        self.assertNotIn("fizička lica", shown)
        self.assertTrue(dlg.maker.openExternalLinks())
        self.assertTrue(dlg.contact.openExternalLinks())

    def test_pin_field_turns_on_secure_keyboard_entry(self):
        from PySide6.QtCore import QEvent
        from PySide6.QtGui import QFocusEvent

        class FakeCarbon:
            def __init__(self):
                self.calls = []

            def EnableSecureEventInput(self):
                self.calls.append("on")

            def DisableSecureEventInput(self):
                self.calls.append("off")

        sh = self.sheet()
        fake = sh.secure_input.lib = FakeCarbon()
        for t in (QEvent.FocusIn, QEvent.FocusIn, QEvent.FocusOut, QEvent.FocusIn):
            QApplication.sendEvent(sh.pin_edit, QFocusEvent(t))
        self.assertEqual(fake.calls, ["on", "off", "on"])  # balanced, never twice
        sh.reject()
        self.assertEqual(fake.calls, ["on", "off", "on", "off"])
        self.assertIsNone(self.sheet(needs_pin=False).secure_input)

    @unittest.skipUnless(sys.platform == "darwin", "macOS secure event input")
    def test_secure_keyboard_entry_is_real(self):
        from qessign.gui.keyboard import SecureInput, secure_input_enabled
        if secure_input_enabled():
            self.skipTest("another app holds secure input")
        s = SecureInput()
        s.enable()
        self.assertTrue(secure_input_enabled())
        s.disable()
        self.assertFalse(secure_input_enabled())

    def test_sign_sheet_needs_a_pin(self):
        sh = self.sheet()
        self.assertFalse(sh.ok_btn.isEnabled())
        sh._accept()
        self.assertNotEqual(sh.result(), QDialog.Accepted)
        sh.pin_edit.setText(PIN)
        self.assertTrue(sh.ok_btn.isEnabled())
        sh._accept()
        self.assertEqual(sh.result(), QDialog.Accepted)
        self.assertEqual(sh.take_pin(), PIN)
        self.assertEqual(sh.pin_edit.text(), "")              # handed over once
        self.assertEqual(sh.take_pin(), "")

    def test_sign_sheet_warns_about_a_pin_that_is_not_all_digits(self):
        sh = self.sheet()
        for pin, warned in (("1234", False), ("12ш4", True), ("12 4", True),
                            ("１２３４", True), ("", False)):
            sh.pin_edit.setText(pin)
            self.assertEqual(sh.pin_warn.isVisibleTo(sh), warned, pin)
        sh.pin_edit.setText("12ш4")
        self.assertTrue(sh.ok_btn.isEnabled())               # a warning, never a block

    def test_sign_sheet_final_try_needs_the_tick(self):
        sh = self.sheet(pin_state="final_try")
        sh.pin_edit.setText(PIN)
        self.assertFalse(sh.ok_btn.isEnabled())
        sh.final_cb.setChecked(True)
        self.assertTrue(sh.ok_btn.isEnabled())
        self.assertTrue(sh.confirmed_final_try())
        sh.reject()
        self.assertEqual(sh.pin_edit.text(), "")              # cancelled: nothing kept

    def test_sign_sheet_when_logged_in_and_name_choices(self):
        sh = self.sheet(needs_pin=False, name_style=("latin", "upper"))
        self.assertIsNone(sh.pin_edit)
        self.assertTrue(sh.ok_btn.isEnabled())
        self.assertEqual(sh.name_box.currentText(), "PETAR PETROVIĆ")
        self.assertEqual(sh.name_style(), ("latin", "upper"))   # unchanged: the saved choice stays
        sh.name_box.setCurrentIndex(sh.name_box.findText("Petar Petrović"))
        self.assertEqual(sh.name_style(), ("latin", "title"))
        latin = self.sheet(cert={"cn": "Ana Anić 1234567890123 Sign"})
        self.assertEqual([latin.name_box.itemText(i) for i in range(latin.name_box.count())],
                         ["Ana Anić", "ANA ANIĆ"])               # no Cyrillic made from Latin
        hidden = self.sheet(cert=None)                            # read only after the PIN
        self.assertIsNone(hidden.name_box)


if __name__ == "__main__":
    unittest.main()
