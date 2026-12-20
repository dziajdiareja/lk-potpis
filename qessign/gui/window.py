"""The main window.

  top     Potpisujem kao: [device v] [Osveži]            [+ Dodaj fajlove]
          certificate line
  left    files with their preflight status; detail of the selected one;
          "Ista pozicija za sve"
  right   page picker and the page, where the stamp box is placed
  options Vidljiv potpis, Vremenski žig (off: no TSA), Detalji potpisa
  bottom  PIN, PIN state, [Potpiši N fajlova]

PIN rules: one login attempt per click, never retried; the field is
cleared as soon as the PIN is sent; a final try needs its own
confirmation; a locked PIN disables signing. After a login the session
stays open for further batches, with no PIN kept in this process, until
"Odjavi se", a locked screen, sleep or idle time ends it (gui/guard.py),
or "Osveži" opens the device again.
"""

import datetime as dt
import html
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QMetaObject, Qt, Signal, Slot
from PySide6.QtGui import QAction, QColor, QKeySequence, QPalette
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout,
    QFrame, QGridLayout, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QProgressBar, QPushButton, QSplitter, QTextBrowser,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from .. import batch, preflight, resources, stamp
from .. import settings as settingsmod
from . import text
from .dialogs import AboutDialog, SettingsDialog, SignSheet
from .guard import SessionGuard
from .preview import PageView
from .tasks import DeviceScan, PreflightQueue, start_controller

BROWSE = "browse"
COLORS = {"ok": QColor(30, 130, 60), "warn": QColor(180, 110, 0),
          "danger": QColor(190, 30, 30), "muted": QColor(120, 120, 120)}

OPEN_ERRORS = {
    "no_token": "U čitaču nema kartice, ili je uređaj izvađen.",
    "multiple_tokens": "Pronađeno je više kartica/tokena za ovaj modul.",
    "no_qualified_cert": "Na uređaju nema kvalifikovanog sertifikata za potpisivanje.",
    "multiple_qualified": "Na uređaju je više kvalifikovanih sertifikata.",
    "chain_incomplete": "Lanac sertifikata nije potpun (nedostaje sertifikat izdavaoca).",
    "module_load_failed": "Upravljački program (PKCS#11 modul) ne može da se učita.",
    "worker_exit": "Proces za potpisivanje se neočekivano zaustavio.",
    "cert_expired": "Sertifikat na kartici je istekao: njime više ne može da se potpisuje.",
    "cert_not_yet_valid": "Sertifikat na kartici još ne važi: njime još ne može da se potpisuje.",
    "key_not_found": "Na kartici nije pronađen privatni ključ za sertifikat za potpisivanje.",
    "pin_per_signature": "Ova kartica ili token traži PIN pre svakog potpisa. Aplikacija takve "
                         "uređaje još ne podržava.",
}

CERT_DATES = ("cert_expired", "cert_not_yet_valid")


def open_error_text(code: str, message: str) -> str:
    """The Serbian line for a refused device, with the detail worth keeping."""
    text_ = OPEN_ERRORS.get(code, message)
    if code == "chain_incomplete":
        text_ += f" ({message})"
    elif code in CERT_DATES:
        day = re.search(r"\d{4}-\d{2}-\d{2}", message)
        if day:
            text_ += (f" Važio je do {day.group()}." if code == "cert_expired"
                      else f" Važi od {day.group()}.")
    return text_


@dataclass
class Row:
    id: int
    path: Path
    item: QTreeWidgetItem
    report: preflight.Report | None = None
    ack: bool = False                 # included after its warning (preflight needs_ack)
    page: int | None = None           # per-file placement (0-based)
    box: tuple | None = None
    signed_out: Path | None = None
    stamp_dropped: bool = False       # signed invisibly: the document is certified
    error: str | None = None


class ProgressDialog(QDialog):
    cancelRequested = Signal()

    def __init__(self, total: int, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Potpisivanje")
        self.setModal(True)
        self.setMinimumWidth(460)
        lay = QVBoxLayout(self)
        self.label = QLabel("Pripremam…")
        self.bar = QProgressBar()
        self.bar.setRange(0, total)
        self.cancel_btn = QPushButton("Prekini posle ovog fajla")
        self.cancel_btn.clicked.connect(self._cancel)
        lay.addWidget(self.label)
        lay.addWidget(self.bar)
        lay.addWidget(self.cancel_btn, alignment=Qt.AlignRight)

    def _cancel(self):
        self.cancel_btn.setEnabled(False)
        self.label.setText("Prekidam posle fajla koji se upravo potpisuje…")
        self.cancelRequested.emit()

    def reject(self):           # Esc / close button = cancel, never a hard stop
        if self.cancel_btn.isEnabled():
            self._cancel()


class MainWindow(QMainWindow):
    requestOpen = Signal(str)
    requestClose = Signal()
    requestLogin = Signal(str, bool)
    requestSign = Signal(object, object, object)

    def __init__(self, device_provider=None, chain_dir=None, env=None, audit_path=None,
                 trust=None, autoscan=True, settings_path=None):
        super().__init__()
        self.setWindowTitle("QES potpisivanje")
        self.resize(1240, 860)
        self.setAcceptDrops(True)

        self._device_provider = device_provider
        self.rows: dict[int, Row] = {}
        self._next_id = 1
        self.current: Row | None = None
        self.page_index = 0
        self.page_count = 0
        self.page_rotation = 0
        self.global_place = {"page": None, "box": None}   # page: "last" | int
        self.module: str | None = None
        self.opened: dict | None = None
        self.logged_in = False
        self.pin_state = None
        self.busy = False
        self._pending = None
        self._progress: ProgressDialog | None = None
        self._job_rows: dict = {}
        self._last_jobs: list = []
        self._populating = False
        self._scan = None
        self._preferred: str | None = None     # device to open again after Osveži
        self._scan_after_close = False
        self._logout_after_batch: str | None = None
        self._sheet: SignSheet | None = None   # the signing sheet, while it is open

        self.guard = SessionGuard(parent=self)
        self.guard.expired.connect(self._on_guard_expired)
        self.preflight = PreflightQueue(trust)
        self.preflight.report.connect(self._on_report)
        self.ctl, self.ctl_thread = start_controller(chain_dir, env, audit_path)
        self.requestOpen.connect(self.ctl.open)
        self.requestClose.connect(self.ctl.close)
        self.requestLogin.connect(self.ctl.login)
        self.requestSign.connect(self.ctl.sign)
        self.ctl.opened.connect(self._on_opened)
        self.ctl.openFailed.connect(self._on_open_failed)
        self.ctl.loggedIn.connect(self._on_logged_in)
        self.ctl.loginFailed.connect(self._on_login_failed)
        self.ctl.jobEvent.connect(self._on_job_event)
        self.ctl.batchDone.connect(self._on_batch_done)
        self.ctl.closed.connect(self._on_ctl_closed)

        self.settings_path = settings_path
        self.settings = settingsmod.load(settings_path)
        self._build()
        self._apply_settings()
        self._update_sign()
        if autoscan:
            self.rescan()

    # ==================================================================
    # layout
    # ==================================================================
    def _build(self):
        central = QWidget()
        outer = QVBoxLayout(central)
        outer.setContentsMargins(12, 10, 12, 10)

        # The device and its certificate as one unit: the certificate line
        # sits right under the dropdown, aligned with it.
        top = QGridLayout()
        top.setHorizontalSpacing(8)
        top.setVerticalSpacing(3)
        top.addWidget(QLabel("Potpisujem kao:"), 0, 0)
        self.device_box = QComboBox()
        self.device_box.setMinimumWidth(420)
        self.device_box.currentIndexChanged.connect(self._on_device_chosen)
        top.addWidget(self.device_box, 0, 1)
        self.refresh_btn = QPushButton("Osveži")
        self.refresh_btn.setToolTip("Ponovo potraži karticu ili token")
        self.refresh_btn.clicked.connect(self.rescan)
        top.addWidget(self.refresh_btn, 0, 2)
        self.cert_label = QLabel("")
        self.cert_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.cert_label.setWordWrap(True)
        self.cert_label.setContentsMargins(4, 0, 0, 0)
        top.addWidget(self.cert_label, 1, 1, 1, 3)
        top.setColumnStretch(3, 1)
        outer.addLayout(top)
        outer.addSpacing(6)

        split = QSplitter(Qt.Horizontal)
        split.addWidget(self._build_left())
        split.addWidget(self._build_right())
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([400, 840])
        outer.addWidget(split, 1)

        outer.addWidget(self._hline())
        outer.addLayout(self._build_options())
        outer.addWidget(self.details)
        self.setCentralWidget(central)

        file_menu = self.menuBar().addMenu("Fajl")
        add = QAction("Dodaj fajlove…", self)
        add.setShortcut(QKeySequence.Open)
        add.triggered.connect(self._choose_files)
        file_menu.addAction(add)
        prefs = QAction("Podešavanja…", self)
        prefs.setMenuRole(QAction.PreferencesRole)      # macOS: moves to the app menu, Cmd+,
        prefs.setShortcut(QKeySequence.Preferences)
        prefs.triggered.connect(self.open_settings)
        file_menu.addAction(prefs)
        help_menu = self.menuBar().addMenu("Pomoć")
        about = QAction("O aplikaciji QES potpisivanje", self)
        about.setMenuRole(QAction.AboutRole)            # macOS: first item of the app menu
        about.triggered.connect(lambda: self.show_about())
        help_menu.addAction(about)
        # Also in sight, bottom right: who made it, and the free-use note.
        self.about_link = QLabel('<a href="about">O aplikaciji</a>')
        self.about_link.setTextFormat(Qt.RichText)
        self.about_link.setContentsMargins(0, 0, 10, 2)
        self.about_link.linkActivated.connect(lambda _: self.show_about())
        self.statusBar().addPermanentWidget(self.about_link)

        delete = QAction(self)
        delete.setShortcuts([QKeySequence.Delete, QKeySequence(Qt.Key_Backspace)])
        delete.triggered.connect(self._remove_selected)
        self.files.addAction(delete)
        delete.setShortcutContext(Qt.WidgetShortcut)

    def show_about(self):
        AboutDialog(self).exec()

    @staticmethod
    def _hline():
        line = QFrame()
        line.setFrameShape(QFrame.HLine)
        line.setFrameShadow(QFrame.Sunken)
        return line

    def _build_left(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 6, 0)
        actions = QHBoxLayout()
        self.add_btn = QPushButton("+ Dodaj fajlove")
        self.add_btn.clicked.connect(self._choose_files)
        actions.addWidget(self.add_btn)
        actions.addStretch(1)
        self.remove_btn = QPushButton("Ukloni")
        self.remove_btn.setToolTip("Ukloni izabrane fajlove sa liste (fajlovi ostaju na disku)")
        self.remove_btn.clicked.connect(self._remove_selected)
        actions.addWidget(self.remove_btn)
        lay.addLayout(actions)
        self.count_label = QLabel("Nema fajlova. Prevucite PDF fajlove ili folder ovde.")
        lay.addWidget(self.count_label)
        self.files = QTreeWidget()
        self.files.setColumnCount(2)
        self.files.setHeaderLabels(["Fajl", "Status"])
        self.files.setRootIsDecorated(False)
        self.files.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.files.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.files.header().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.files.currentItemChanged.connect(self._on_row_selected)
        self.detail_label = QLabel("<b>Izabrani fajl:</b> status i postojeći potpisi")
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.setMinimumHeight(60)
        self.detail.setPlaceholderText("Izaberite fajl u listi da vidite da li je spreman za "
                                       "potpis i koje potpise već sadrži.")
        self.ack_cb = QCheckBox("Svejedno potpiši ovaj fajl")
        self.ack_cb.setVisible(False)
        self.ack_cb.toggled.connect(self._on_ack)
        lower = QWidget()
        ll = QVBoxLayout(lower)
        ll.setContentsMargins(0, 4, 0, 0)
        ll.addWidget(self.detail_label)
        ll.addWidget(self.detail, 1)
        ll.addWidget(self.ack_cb)
        vsplit = QSplitter(Qt.Vertical)
        vsplit.setChildrenCollapsible(False)
        vsplit.addWidget(self.files)
        vsplit.addWidget(lower)
        vsplit.setStretchFactor(0, 1)
        vsplit.setStretchFactor(1, 0)
        vsplit.setSizes([520, 150])
        lay.addWidget(vsplit, 1)
        return w

    def _build_right(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 0, 0, 0)
        opts = QHBoxLayout()
        self.stamp_cb = QCheckBox("Vidljiv potpis na strani")
        self.stamp_cb.setChecked(True)
        self.stamp_cb.toggled.connect(self._on_stamp_toggled)
        opts.addWidget(self.stamp_cb)
        opts.addSpacing(18)
        self.same_cb = QCheckBox("Ista pozicija potpisa za sve fajlove")
        self.same_cb.setChecked(True)
        self.same_cb.toggled.connect(self._on_same_toggled)
        opts.addWidget(self.same_cb)
        opts.addStretch(1)
        lay.addLayout(opts)
        nav = QHBoxLayout()
        # Regular push buttons like every other one in the window, kept
        # narrow: they hold a single symbol.
        self.first_btn, self.prev_btn = QPushButton("⏮"), QPushButton("◀")
        self.next_btn, self.last_btn = QPushButton("▶"), QPushButton("⏭")
        for b in (self.first_btn, self.prev_btn, self.next_btn, self.last_btn):
            b.setFixedWidth(44)
            b.setAutoDefault(False)
        self.first_btn.setToolTip("Prva strana")
        self.prev_btn.setToolTip("Prethodna strana")
        self.next_btn.setToolTip("Sledeća strana")
        self.last_btn.setToolTip("Poslednja strana")
        self.page_label = QLabel("")
        self.page_label.setMinimumWidth(190)
        self.page_label.setAlignment(Qt.AlignCenter)
        for b in (self.first_btn, self.prev_btn):
            nav.addWidget(b)
        nav.addWidget(self.page_label)
        for b in (self.next_btn, self.last_btn):
            nav.addWidget(b)
        nav.addStretch(1)
        self.template_box = QComboBox()
        self.template_box.setToolTip("Sačuvane pozicije potpisa")
        self.template_box.setSizeAdjustPolicy(QComboBox.AdjustToContents)
        self.template_box.activated.connect(self._on_template_chosen)
        nav.addWidget(self.template_box)
        self.save_tpl_btn = QPushButton("Sačuvaj šablon…")
        self.save_tpl_btn.setToolTip("Sačuvaj ovu poziciju potpisa pod imenom, za sledeće ugovore")
        self.save_tpl_btn.clicked.connect(self._save_template)
        nav.addWidget(self.save_tpl_btn)
        self.clear_box_btn = QPushButton("Ukloni potpis")
        self.clear_box_btn.setToolTip("Ukloni potpis sa ove strane")
        self.clear_box_btn.clicked.connect(self._clear_box)
        nav.addWidget(self.clear_box_btn)
        self.first_btn.clicked.connect(lambda: self._go(0))
        self.prev_btn.clicked.connect(lambda: self._go(self.page_index - 1))
        self.next_btn.clicked.connect(lambda: self._go(self.page_index + 1))
        self.last_btn.clicked.connect(lambda: self._go(self.page_count - 1))
        lay.addLayout(nav)
        self.view = PageView()
        self.view.boxChanged.connect(self._on_box)
        lay.addWidget(self.view, 1)
        self.place_hint = QLabel("Prevucite pravougaonik na strani, ili kliknite da postavite "
                                 "potpis standardne veličine (140 × 71 pt). Potpis možete i pomeriti.")
        self.place_hint.setWordWrap(True)
        self.place_hint.setStyleSheet("color: gray")
        lay.addWidget(self.place_hint)
        return w

    def _build_options(self):
        """One bar under the page: the sign button (the one main action) on
        the left with why it is disabled or the PIN state next to it; where
        signed files go and the signature details on the right. The PIN is
        asked in the sheet "Potpiši" opens."""
        lay = QHBoxLayout()
        lay.setContentsMargins(0, 4, 0, 0)
        self.sign_btn = QPushButton(text.sign_button(0))
        self.sign_btn.setObjectName("signButton")
        self.sign_btn.setDefault(True)
        self.sign_btn.setMinimumWidth(220)
        self.sign_btn.setStyleSheet(self._sign_style())
        self.sign_btn.clicked.connect(self._sign_clicked)
        lay.addWidget(self.sign_btn)
        lay.addSpacing(8)
        self.hint = QLabel("")              # why the button is disabled
        self.hint.setStyleSheet("color: gray")
        lay.addWidget(self.hint)
        self.pin_label = QLabel("")         # PIN / session state, only when worth saying
        lay.addWidget(self.pin_label)
        self.logout_btn = QPushButton("Odjavi se")
        self.logout_btn.setToolTip("Zatvori prijavu na kartici: sledeće potpisivanje traži PIN")
        self.logout_btn.clicked.connect(lambda: self.logout())
        self.logout_btn.setVisible(False)
        lay.addWidget(self.logout_btn)
        lay.addStretch(1)
        self.output_label = QLabel("")
        lay.addWidget(self.output_label)
        self.output_btn = QPushButton("Promeni…")
        self.output_btn.setToolTip("Gde se čuvaju potpisani fajlovi i kako se zovu (Podešavanja)")
        self.output_btn.clicked.connect(self.open_settings)
        lay.addWidget(self.output_btn)
        lay.addSpacing(12)
        self.details_open = False
        self.details_btn = QPushButton("Detalji potpisa ▸")
        self.details_btn.setToolTip("Svrha / Razlog, Mesto, Kontakt (neobavezno)")
        self.details_btn.clicked.connect(lambda: self._set_details(not self.details_open))
        lay.addWidget(self.details_btn)

        self.details = QWidget()
        form = QFormLayout(self.details)
        form.setContentsMargins(0, 0, 0, 0)
        self.reason_edit = QLineEdit(placeholderText="neobavezno; ako je uneto, prikazuje se u vidljivom potpisu")
        self.location_edit = QLineEdit(placeholderText="neobavezno")
        self.contact_edit = QLineEdit(placeholderText="neobavezno")
        form.addRow("Svrha / Razlog:", self.reason_edit)
        form.addRow("Mesto:", self.location_edit)
        form.addRow("Kontakt:", self.contact_edit)
        self.reason_edit.textChanged.connect(self._update_caption)
        self.details.setVisible(False)
        return lay

    @staticmethod
    def _sign_style() -> str:
        pal = QApplication.palette()
        role = getattr(QPalette.ColorRole, "Accent", QPalette.ColorRole.Highlight)
        accent = pal.color(role)
        return (
            "QPushButton#signButton { background: %s; color: white; border: none; "
            "border-radius: 7px; padding: 9px 26px; font-size: 15px; font-weight: 600; } "
            "QPushButton#signButton:hover { background: %s; } "
            "QPushButton#signButton:pressed { background: %s; } "
            "QPushButton#signButton:disabled { background: %s; color: %s; }"
            % (accent.name(), accent.darker(110).name(), accent.darker(125).name(),
               pal.color(QPalette.Button).name(), pal.color(QPalette.Disabled, QPalette.ButtonText).name()))

    # ==================================================================
    # devices and session
    # ==================================================================
    def rescan(self):
        """Osveži: close the open device first, then look again and open
        what is found. Never keeps a session across a rescan: a card swapped
        for another in the same reader uses the same driver, and probing a
        driver while a session holds the card can disturb both."""
        if self.busy or (self._scan is not None and self._scan.isRunning()) or self._scan_after_close:
            return
        self.refresh_btn.setEnabled(False)
        self._populating = True
        self.device_box.clear()
        self.device_box.addItem("Tražim karticu ili token…", None)
        self._populating = False
        had_session = self.module is not None
        self._preferred = self.module
        self._session_reset("")
        self._set_cert("", "")
        if had_session:
            self._scan_after_close = True
            self.requestClose.emit()           # the scan starts once it is closed
        else:
            self._start_scan()

    def _start_scan(self):
        self._scan = DeviceScan(self._device_provider, self)
        self._scan.found.connect(self._on_devices)
        self._scan.start()

    @Slot()
    def _on_ctl_closed(self):
        if self._scan_after_close:
            self._scan_after_close = False
            self._start_scan()

    @Slot(object, object)
    def _on_devices(self, found, notes):
        self.refresh_btn.setEnabled(True)
        self._populating = True
        self.device_box.clear()
        pick = 0
        for i, d in enumerate(found):
            self.device_box.addItem(f"{d.kind} — {d.label}", d)
            if str(d.module) == self._preferred:
                pick = i                         # the device in use before Osveži
        if not found:
            self.device_box.addItem("Nije pronađen uređaj — ubacite karticu i kliknite Osveži", None)
        self.device_box.addItem("Izaberi PKCS#11 modul…", BROWSE)
        if found:
            self.device_box.setCurrentIndex(pick)
        self._populating = False
        if found:
            self._open(str(found[pick].module))
        else:
            self._session_reset("")
            self._set_cert("Nije pronađena kartica ni token."
                           + (" " + " ".join(notes) if notes else ""), "warn")

    def _on_device_chosen(self, index):
        if self._populating or index < 0:
            return
        data = self.device_box.itemData(index)
        if data == BROWSE:
            path, _ = QFileDialog.getOpenFileName(self, "PKCS#11 modul", "/Library",
                                                  "PKCS#11 modul (*.dylib *.so)")
            if path:
                self._populating = True
                self.device_box.insertItem(index, f"Ručno izabran modul — {Path(path).name}", path)
                self.device_box.setCurrentIndex(index)
                self._populating = False
                self._open(path)
            return
        if data is None:
            return
        module = data if isinstance(data, str) else str(data.module)
        if module != self.module or self.opened is None:
            self._open(module)

    def _open(self, module: str):
        self._session_reset(module)
        self._set_cert("Otvaram uređaj…", "muted")
        self.requestOpen.emit(module)

    def _session_reset(self, module):
        self.module = module or None
        self.opened = None
        self.logged_in = False
        self.guard.disarm()
        self.pin_state = None
        self._show_pin_state()
        self._update_sign()

    def logout(self, reason: str = ""):
        """End the logged-in session: the device is opened again without a
        login, so the next batch asks for the PIN."""
        if not self.logged_in:
            return
        if self.busy:                          # never cut a batch short: right after it
            self._logout_after_batch = reason
            return
        if self._sheet is not None and not self._sheet.needs_pin:
            self._sheet.reject()               # it offered to sign without a PIN: no longer so
        self._open(self.module)
        self.statusBar().showMessage(
            "Odjavljeni ste" + (f" ({reason})" if reason else "")
            + ". Sledeće potpisivanje traži PIN.")

    @Slot(str)
    def _on_guard_expired(self, reason):
        self.logout(reason)

    def _set_cert(self, message: str, tone: str = ""):
        color = COLORS.get(tone)
        self.cert_label.setStyleSheet(f"color: {color.name()}" if color else "")
        self.cert_label.setText(message)

    @Slot(object)
    def _on_opened(self, ev):
        self.opened = ev
        cert = ev.get("cert")
        if cert:
            self._show_cert(cert)
        else:
            self._set_cert("Sertifikat se čita posle unosa PIN-a.", "muted")
        self._set_pin_state(ev.get("pin_state"))
        self._update_caption()
        self._update_sign()

    def _show_cert(self, cert):
        until = (cert.get("not_after") or "")[:10]
        tone = "" if cert.get("valid_now", True) else "danger"
        msg = (f"Sertifikat: <b>{html.escape(cert.get('display_name') or cert.get('cn', ''))}</b> — "
               f"izdavalac {html.escape(cert.get('issuer', ''))}, važi do {until}")
        if not cert.get("valid_now", True):
            msg += " — <b>SERTIFIKAT NE VAŽI</b>"
        self._set_cert(msg, tone)

    @Slot(str, str)
    def _on_open_failed(self, code, message):
        self.opened = None
        self._set_cert(open_error_text(code, message), "danger")
        self._update_sign()

    def _set_pin_state(self, state):
        self.pin_state = state
        self._show_pin_state()

    def _show_pin_state(self):
        """Quiet when all is well: the PIN state shows only when it is not
        normal (loud for final try and locked), and a session in use says
        that the next batch needs no PIN."""
        if self.pin_state in ("low", "final_try", "locked"):
            label, tone = text.PIN_STATE[self.pin_state]
        elif self.logged_in:
            label, tone = "Prijavljeni ste: sledeće potpisivanje ne traži PIN.", "muted"
        else:
            label, tone = "", ""
        self.logout_btn.setVisible(self.logged_in)
        color = COLORS.get(tone)
        self.pin_label.setText(label)
        self.pin_label.setStyleSheet(
            f"color: {color.name()}; font-weight: bold" if tone == "danger"
            else (f"color: {color.name()}" if color else ""))

    # ==================================================================
    # files
    # ==================================================================
    def _choose_files(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "Izaberite PDF fajlove", "", "PDF (*.pdf *.PDF)")
        if paths:
            self.add_paths(paths)

    def add_paths(self, paths):
        known = {r.path.resolve() for r in self.rows.values()}
        added, skipped = [], []
        for p in batch.expand_inputs(paths, self.settings.suffix, skipped):
            if not p.is_file() or p.resolve() in known:
                continue
            known.add(p.resolve())
            item = QTreeWidgetItem([p.name, text.STATUS_CHECKING])
            item.setToolTip(0, str(p))
            item.setForeground(1, COLORS["muted"])
            row = Row(self._next_id, p, item)
            item.setData(0, Qt.UserRole, row.id)
            self.rows[row.id] = row
            self._next_id += 1
            self.files.addTopLevelItem(item)
            self.preflight.add(row.id, p)
            added.append(row)
        if added and self.current is None:
            self.files.setCurrentItem(added[0].item)
        if skipped:
            self.statusBar().showMessage(
                f"Iz foldera nije dodato: {text.files(len(skipped))} sa nastavkom "
                f"„{self.settings.suffix}“ (već potpisani). Takav fajl dodajte pojedinačno.")
        self._update_counts()
        return added

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        self.add_paths([u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()])

    def _remove_selected(self):
        if self.busy:
            return
        for item in self.files.selectedItems():
            row = self.rows.pop(item.data(0, Qt.UserRole), None)
            self.files.takeTopLevelItem(self.files.indexOfTopLevelItem(item))
            if row is self.current:
                self.current = None
        if self.current is None:
            if self.files.topLevelItemCount():
                self.files.setCurrentItem(self.files.topLevelItem(0))
            else:
                self.view.clear()
                self.detail.clear()
                self.page_label.setText("")
        self._update_counts()

    @Slot(int, object)
    def _on_report(self, row_id, report):
        row = self.rows.get(row_id)
        if row is None:
            return
        row.report = report
        if row.signed_out is None:
            self._paint_status(row)
        if row is self.current:
            self._show_detail(row)
            self._refresh_page()
        self._update_counts()

    def _recheck(self, row: Row):
        """The file changed after it was checked: check it again, from
        scratch (any tick is gone), and show the new version."""
        row.report, row.ack, row.error = None, False, None
        self._paint_status(row)
        if row is self.current:
            self.view.clear()                    # the preview still had the old file open
            self._on_row_selected(row.item)
        self.preflight.add(row.id, row.path)

    def _paint_status(self, row: Row):
        r = row.report
        if row.signed_out is not None:
            label, tone, tip = text.STATUS_SIGNED, "ok", str(row.signed_out)
            if row.stamp_dropped:
                label = f"{text.STATUS_SIGNED} (bez vidljivog potpisa)"
                tip += "\n" + text.STAMP_DROPPED_WHY
        elif row.error:
            label, tone, tip = text.STATUS_FAILED, "danger", row.error
        elif r is None:
            label, tone, tip = text.STATUS_CHECKING, "muted", ""
        else:
            label, tip = r.label, r.message
            waiting = r.needs_ack and not row.ack
            tone = ("danger" if not r.signable or (waiting and r.alarm) else
                    "warn" if waiting or r.warn else "")
        row.item.setText(1, label)
        row.item.setToolTip(1, tip)
        row.item.setForeground(1, COLORS.get(tone, self.palette().text().color()))

    def _update_counts(self):
        n = len(self.rows)
        if not n:
            self.count_label.setText("Nema fajlova. Prevucite PDF fajlove ili folder ovde.")
        else:
            self.count_label.setText(text.files(n))
        self._update_sign()

    def _on_row_selected(self, item, _previous=None):
        self.current = self.rows.get(item.data(0, Qt.UserRole)) if item else None
        if self.current is None:
            self.detail.clear()          # back to the placeholder
            return
        self._show_detail(self.current)
        try:
            count, _ = self.view.show_page(self.current.path, 0)
        except Exception as e:
            self.view.clear(f"Strana ne može da se prikaže: {type(e).__name__}")
            self.page_count = 0
            return
        self.page_count = count
        self._go(self._page_for(self.current), keep_count=True)

    def _show_detail(self, row: Row):
        r = row.report
        e = html.escape
        if row.signed_out is not None:
            body = f"<b>{text.STATUS_SIGNED}</b><br>{e(str(row.signed_out))}"
            if row.stamp_dropped:
                body = (f"<b>{text.STATUS_SIGNED} ({e(text.STAMP_DROPPED)})</b>"
                        f"<br>{e(str(row.signed_out))}<br><i>{e(text.STAMP_DROPPED_WHY)}</i>")
        elif r is None:
            body = text.STATUS_CHECKING
        else:
            parts = [f"<b>{e(r.label)}</b>"]
            if row.error:
                parts.append(f"<span style='color:#b00'>Poslednji pokušaj: {e(row.error)}</span>")
            if r.message:
                parts.append(e(r.message))
            if r.advice:
                parts.append(f"<i>{e(r.advice)}</i>")
            for n in r.notes:
                parts.append(f"Napomena: {e(n)}")
            if not r.signatures and r.status == preflight.READY:
                parts.append("U fajlu nema postojećih potpisa.")
            if r.signatures:
                items = []
                for s in r.signatures:
                    tone = {"ok": "#1e823c", "unknown": "#8a6d00"}.get(s.verdict, "#b00")
                    who = e(s.signer or "?")
                    extra = " — <b>ključ za autentifikaciju</b>" if s.auth_key else ""
                    notes = "".join(f"<br><small>napomena: {e(n)}</small>" for n in s.notes)
                    items.append(
                        f"<li><b>{e(s.field)}</b>: <span style='color:{tone}'>{e(s.verdict_text)}</span>"
                        f" — {e(s.reason)}<br><small>{who}, izdavalac {e(s.issuer or '?')}, "
                        f"{e(s.subfilter or '')}{extra}</small>{notes}</li>")
                parts.append("Postojeći potpisi:<ul>" + "".join(items) + "</ul>")
                if r.trust_snapshot:
                    parts.append(f"<small>Lista pouzdanih izdavalaca: stanje {e(r.trust_snapshot)}. "
                                 "Opoziv sertifikata nije proveren (bez mreže).</small>")
            body = "<br>".join(parts)
        self.detail.setHtml(body)
        needs = bool(r and r.needs_ack and row.signed_out is None)
        self.ack_cb.blockSignals(True)
        self.ack_cb.setVisible(needs)
        self.ack_cb.setChecked(row.ack)
        self.ack_cb.blockSignals(False)

    def _on_ack(self, on):
        if self.current is not None:
            self.current.ack = on
            self._paint_status(self.current)
            self._update_sign()

    # ==================================================================
    # pages and placement
    # ==================================================================
    def _page_for(self, row: Row) -> int:
        last = max(self.page_count - 1, 0)
        if self.same_cb.isChecked():
            page = self.global_place["page"]
            if page in (None, "last"):
                return last
            return min(page, last)
        return row.page if row.page is not None else last

    def _go(self, index, keep_count=False):
        if self.current is None or not self.page_count:
            return
        index = max(0, min(index, self.page_count - 1))
        try:
            count, rotation = self.view.show_page(self.current.path, index)
        except Exception as e:
            self.view.clear(f"Strana ne može da se prikaže: {type(e).__name__}")
            return
        self.page_count, self.page_index, self.page_rotation = count, index, rotation
        self._refresh_page()

    def _refresh_page(self):
        if self.current is None or not self.page_count:
            return
        last = self.page_index == self.page_count - 1
        self.page_label.setText(f"Strana {self.page_index + 1} od {self.page_count}"
                                + (" (poslednja)" if last else ""))
        self.first_btn.setEnabled(self.page_index > 0)
        self.prev_btn.setEnabled(self.page_index > 0)
        self.next_btn.setEnabled(not last)
        self.last_btn.setEnabled(not last)
        r = self.current.report
        if not self.stamp_cb.isChecked():
            self.view.set_placeable(False, "")
        elif self.current.signed_out is not None:
            self.view.set_placeable(False, "Ovaj fajl je već potpisan u ovoj sesiji.")
        elif r is not None and not r.signable:
            self.view.set_placeable(False, f"{r.label}: {r.message}")
        elif self.page_rotation:
            self.view.set_placeable(False, f"Strana je rotirana ({self.page_rotation}°); vidljiv "
                                           "potpis na rotiranoj strani još nije podržan.")
        else:
            self.view.set_placeable(True)
        self.view.set_box(self._box_here())
        self.clear_box_btn.setEnabled(self._box_here() is not None)
        self.save_tpl_btn.setEnabled(self._box_here() is not None)

    def _box_here(self):
        if self.current is None:
            return None
        if self.same_cb.isChecked():
            page, box = self.global_place["page"], self.global_place["box"]
            if box is None:
                return None
            on_this = (page == "last" and self.page_index == self.page_count - 1) or page == self.page_index
            return box if on_this else None
        row = self.current
        page = self.page_count - 1 if row.page is None else row.page   # None + box = last page
        return row.box if page == self.page_index else None

    @Slot(object)
    def _on_box(self, box):
        if self.current is None:
            return
        if self.same_cb.isChecked():
            page = "last" if self.page_index == self.page_count - 1 else self.page_index
            self.global_place = {"page": page, "box": box}
        else:
            self.current.page, self.current.box = self.page_index, box
        self.clear_box_btn.setEnabled(box is not None)
        self.save_tpl_btn.setEnabled(box is not None)
        self.template_box.setCurrentIndex(0)           # placed by hand now
        self._update_sign()

    def _clear_box(self):
        if self.same_cb.isChecked():
            self.global_place = {"page": None, "box": None}
        elif self.current is not None:
            self.current.page, self.current.box = None, None
        self.view.set_box(None)
        self.clear_box_btn.setEnabled(False)
        self.save_tpl_btn.setEnabled(False)
        self.template_box.setCurrentIndex(0)
        self._update_sign()

    def _on_same_toggled(self, same):
        if same and self.current is not None and self.current.box is not None:
            last = self.current.page == self.page_count - 1
            self.global_place = {"page": "last" if last else self.current.page, "box": self.current.box}
        elif not same and self.global_place["box"] is not None:
            for row in self.rows.values():
                if row.box is None:
                    row.page = None if self.global_place["page"] == "last" else self.global_place["page"]
                    row.box = self.global_place["box"]
        if self.current is not None:
            self._go(self._page_for(self.current))
        self.settings.same_placement = same
        self._save_settings()
        self._update_sign()

    def _on_stamp_toggled(self, on):
        self.same_cb.setEnabled(on and not self.busy)
        self._refresh_page()
        self.settings.stamp_visible = on
        self._save_settings()
        self._update_sign()

    def _set_details(self, on: bool):
        self.details_open = on
        self.details.setVisible(on)
        self.details_btn.setText("Detalji potpisa ▾" if on else "Detalji potpisa ▸")

    def _update_caption(self):
        cert = (self.opened or {}).get("cert") or {}
        lines = ["Elektronski potpisao/la:", self._caption_name() or "Ime i prezime",
                 f"Datum i vreme: {dt.datetime.now():%Y-%m-%d %H:%M:%S}"]
        if self.reason_edit.text().strip():
            lines.append(f"Svrha / Razlog: {self.reason_edit.text().strip()}")
        self.view.set_caption(lines)

    # ==================================================================
    # signing
    # ==================================================================
    def eligible(self) -> list[Row]:
        out = []
        for i in range(self.files.topLevelItemCount()):
            row = self.rows[self.files.topLevelItem(i).data(0, Qt.UserRole)]
            r = row.report
            if (r is not None and r.signable and row.signed_out is None
                    and (not r.needs_ack or row.ack)):
                out.append(row)
        return out

    def _placement_missing(self, rows) -> list[Row]:
        if not self.stamp_cb.isChecked():
            return []
        if self.same_cb.isChecked():
            return list(rows) if self.global_place["box"] is None else []
        return [r for r in rows if r.box is None]

    def _update_sign(self):
        rows = self.eligible() if hasattr(self, "files") else []
        n = len(rows)
        self.sign_btn.setText(text.sign_button(n))
        reason = ""
        if self.busy:
            reason = "Potpisivanje je u toku…"
        elif any(r.report is None for r in self.rows.values()):
            reason = "Provera fajlova…"
        elif not n:
            reason = "Dodajte fajlove koji mogu da se potpišu." if not self.rows else "Nema fajlova za potpisivanje."
        elif self.opened is None:
            reason = "Uređaj nije spreman."
        elif self.pin_state == "locked":
            reason = "PIN je blokiran."
        elif self._placement_missing(rows):
            reason = "Postavite potpis na strani (ili isključite vidljiv potpis)."
        self.hint.setText(reason)
        self.sign_btn.setEnabled(not reason)

    def _sign_clicked(self):
        self._update_sign()
        if not self.sign_btn.isEnabled():
            return
        rows = self.eligible()
        out_dir = self.settings.output_dir()
        if out_dir is not None and not out_dir.is_dir():
            self._message(QMessageBox.Warning, "Folder za potpisane fajlove ne postoji",
                          f"{out_dir}\n\nIzaberite drugi folder u Podešavanjima.")
            return
        try:
            jobs = batch.plan([r.path for r in rows], out_dir, self.settings.suffix)
        except ValueError as e:
            self._message(QMessageBox.Warning, "Potpisani fajl bi zamenio original", str(e))
            return
        self._job_rows = {j.id: row for j, row in zip(jobs, rows)}
        for j, row in zip(jobs, rows):
            j.expect = row.report.sha256         # signed only if still the bytes checked
        font = None
        if self.stamp_cb.isChecked():
            font = resources.FONT
            problems = []
            try:
                stamp.check_font(font)
            except stamp.StampError as e:
                problems.append(str(e))
            for j, row in zip(jobs, rows):
                if self.same_cb.isChecked():
                    page = self.global_place["page"]
                    page_1 = None if page == "last" else page + 1
                    box = self.global_place["box"]
                else:
                    page_1 = None if row.page is None else row.page + 1   # None = last page
                    box = row.box
                try:
                    index, placed = stamp.place(j.src, page_1, box)
                    j.stamp = {"page": index, "box": list(placed)}
                except stamp.StampError as e:
                    problems.append(str(e))
            if problems:
                self._message(QMessageBox.Warning, "Potpis ne može da se postavi",
                              "Pre potpisivanja ispravite:\n\n" + "\n".join(problems[:12]))
                return
        if not self._settle_collisions(jobs):
            return
        if not any(j.status == batch.PENDING for j in jobs):
            return
        reason = self.reason_edit.text().strip()
        meta = {k: v for k, v in (("reason", reason),
                                  ("location", self.location_edit.text().strip()),
                                  ("contact", self.contact_edit.text().strip())) if v}
        todo = sum(j.status == batch.PENDING for j in jobs)
        sheet = SignSheet(count=todo, summary=self._sheet_summary(todo, reason, font is not None),
                          cert=self._cert() or None, stamp_on=font is not None,
                          name_style=(self.settings.name_script, self.settings.name_case),
                          needs_pin=not self.logged_in, pin_state=self.pin_state, parent=self)
        self._sheet = sheet
        try:
            accepted = self._run_sign_sheet(sheet)
        finally:
            self._sheet = None
        if not accepted:
            return                       # cancelled: no PIN was sent
        if not sheet.needs_pin and not self.logged_in:
            return                       # logged out while the sheet was open (the status bar says so)
        if font is not None:
            self.settings.name_script, self.settings.name_case = sheet.name_style()
            self._save_settings()
            self._update_caption()
        self._pending = (jobs, meta, font)
        if self.logged_in:
            self._start_sign()
            return
        confirm = sheet.confirmed_final_try()
        pin = sheet.take_pin()           # the field is cleared as it is handed over
        self._set_busy(True)
        self.requestLogin.emit(pin, confirm)   # sent once; a wrong PIN is never resubmitted
        del pin

    def _sheet_summary(self, count: int, reason: str, stamp_on: bool) -> list:
        rows = []
        if not stamp_on:
            rows.append(("Potpis", "nevidljiv: važi, ali se ne prikazuje na strani"))
        elif self.same_cb.isChecked():
            page = self.global_place["page"]
            where = "poslednja strana" if page in (None, "last") else f"strana {page + 1}"
            rows.append(("Potpis", where + (", ista pozicija za sve fajlove" if count > 1 else "")))
        else:
            rows.append(("Potpis", "pozicija izabrana za svaki fajl"))
        if reason:
            rows.append(("Svrha / Razlog", reason))
        rows.append(("Potpisani fajlovi", self._output_text()))
        return rows

    def _run_sign_sheet(self, sheet: SignSheet) -> bool:
        return sheet.exec() == QDialog.Accepted

    def _settle_collisions(self, jobs) -> bool:
        clash = batch.collisions(jobs)
        if not clash:
            return True
        box = QMessageBox(self)
        box.setObjectName("collision")
        box.setIcon(QMessageBox.Question)
        names = "\n".join(j.out.name for j in clash[:8]) + ("\n…" if len(clash) > 8 else "")
        box.setText("Potpisana verzija već postoji")
        box.setInformativeText(f"Za {text.files(len(clash))} potpisani fajl već postoji:\n\n{names}")
        overwrite = box.addButton("Zameni postojeće", QMessageBox.DestructiveRole)
        rename = box.addButton("Sačuvaj kao _2", QMessageBox.AcceptRole)
        skip = box.addButton("Preskoči te fajlove", QMessageBox.ActionRole)
        box.addButton("Odustani", QMessageBox.RejectRole)
        box.setDefaultButton(rename)
        clicked = self._present(box)
        policy = {overwrite: "overwrite", rename: "rename", skip: "skip"}.get(clicked)
        if policy is None:
            return False
        batch.apply_collision_policy(jobs, policy)
        return True

    @Slot(object)
    def _on_logged_in(self, ev):
        self.logged_in = True
        self.guard.arm()
        self.statusBar().clearMessage()
        self._show_pin_state()
        if ev.get("cert"):
            self.opened = {**(self.opened or {}), "cert": ev["cert"]}
            self._show_cert(ev["cert"])
            self._update_caption()
        self._start_sign()

    @Slot(str, str, str)
    def _on_login_failed(self, code, message, state):
        self._set_busy(False)
        self._pending = None
        if state:
            self._set_pin_state(state)
        if code == "pin_incorrect":
            msg = text.WRONG_PIN + ("\n\n" + text.PIN_STATE[state][0] if state in text.PIN_STATE else "")
        elif code == "pin_locked":
            msg = "PIN je blokiran. Kartica mora da se odblokira pre potpisivanja."
        elif code == "worker_exit":
            msg = "Proces za potpisivanje se neočekivano zaustavio. Kliknite Osveži i pokušajte ponovo."
            self._session_reset(self.module)
        elif code in OPEN_ERRORS:        # read only after the PIN, then refused: logged out again
            msg = open_error_text(code, message)
            self._session_reset(self.module)
            self._set_cert(msg, "danger")
        else:
            msg = f"Prijava nije uspela: {message}"
        self._message(QMessageBox.Critical, "Prijava nije uspela", msg)

    def _start_sign(self):
        if not self._pending:
            self._set_busy(False)
            return
        jobs, meta, font = self._pending
        self._pending = None
        self._last_jobs = jobs
        if font is not None:            # the worker writes the name from its certificate
            meta = {**meta, "name_style": {"script": self.settings.name_script,
                                           "case": self.settings.name_case}}
        self._last_meta = meta
        # Remember what was used as next time's defaults; not the reason,
        # which belongs to this document only.
        self.settings.location = self.location_edit.text().strip()
        self.settings.contact = self.contact_edit.text().strip()
        self._save_settings()
        todo = [j for j in jobs if j.status == batch.PENDING]
        self._set_busy(True)
        self._progress = ProgressDialog(len(todo), self)
        self._progress.cancelRequested.connect(self.ctl.cancel)
        self._progress_done = 0
        self._progress_total = len(todo)
        self._progress.show()
        self.requestSign.emit(jobs, meta, font)

    @Slot(object, str)
    def _on_job_event(self, job, kind):
        row = self._job_rows.get(job.id)
        if kind == "progress":
            if self._progress:
                self._progress.label.setText(
                    f"Potpisujem {self._progress_done + 1} od {self._progress_total}: {job.src.name}")
            return
        if kind in (batch.SIGNED, batch.FAILED):
            self._progress_done += 1
            if self._progress:
                self._progress.bar.setValue(self._progress_done)
        if row is None:
            return
        if kind == batch.SIGNED:
            row.signed_out, row.error = job.out, None
            row.stamp_dropped = job.stamp_dropped
        elif kind == batch.FAILED and job.kind == "changed":
            self._recheck(row)
            return
        elif kind == batch.FAILED:
            row.error = job.error
        self._paint_status(row)
        if row is self.current:
            self._show_detail(row)
            self._refresh_page()

    @Slot(object)
    def _on_batch_done(self, result):
        if self._progress:
            self._progress.hide()
            self._progress.deleteLater()
            self._progress = None
        self._set_busy(False)
        code, _, _ = (result.get("stop_reason") or "").partition(": ")
        if not result.get("session_alive", True):
            self._session_reset(self.module)
            if code in CERT_DATES:
                self._set_cert(open_error_text(code, result["stop_reason"]), "danger")
            else:
                self._set_cert("Veza sa karticom je prekinuta. Proverite karticu i kliknite Osveži "
                               "(biće potreban PIN).", "danger")
        elif self.logged_in:
            self.guard.touch()
        # Logged out before the summary waits for "U redu": a lock or sleep
        # during the batch ends the session as soon as the batch is over.
        reason, self._logout_after_batch = self._logout_after_batch, None
        if reason is not None:
            self.logout(reason)
        self._show_summary(result)
        self._update_sign()

    def _show_summary(self, result):
        jobs = self._last_jobs
        lines = [f"Potpisano: {result['signed']}"]
        if result["failed"]:
            lines.append(f"Nije potpisano (greška): {result['failed']}")
        if result["not_attempted"]:
            lines.append(f"Nije pokušano: {result['not_attempted']}")
        if result["skipped"]:
            lines.append(f"Preskočeno: {result['skipped']}")
        stop = result.get("stop_reason")
        if stop:
            if stop == "cancelled":
                stop = "prekinuto na vaš zahtev"
            elif stop.startswith("session lost") or "stopped unexpectedly" in stop:
                stop = "kartica je izvađena ili je veza sa uređajem prekinuta"
            elif stop.partition(": ")[0] in CERT_DATES:
                stop = open_error_text(stop.partition(": ")[0], stop)
            lines.append(f"\nZaustavljeno: {stop}")
        dropped = [j for j in jobs if j.status == batch.SIGNED and j.stamp_dropped]
        if dropped:
            lines.append("")
            lines += [f"• {j.src.name}: potpisan ({text.STAMP_DROPPED})" for j in dropped[:10]]
            lines.append(text.STAMP_DROPPED_WHY)
        failed = [j for j in jobs if j.status in (batch.FAILED, batch.NOT_ATTEMPTED)]
        if failed:
            lines.append("")
            lines += [f"• {j.src.name}: {text.FILE_CHANGED if j.kind == 'changed' else j.error or ''}"
                      for j in failed[:10]]
        box = QMessageBox(self)
        box.setObjectName("summary")
        box.setIcon(QMessageBox.Information if not (result["failed"] or result["not_attempted"])
                    else QMessageBox.Warning)
        box.setText("Potpisivanje završeno")
        box.setInformativeText("\n".join(lines))
        signed = [j.out for j in jobs if j.status == batch.SIGNED]
        reveal = box.addButton("Prikaži u Finder-u", QMessageBox.ActionRole) if signed else None
        box.addButton("U redu", QMessageBox.AcceptRole)
        self._last_summary = box
        clicked = self._present(box)
        if reveal is not None and clicked is reveal and sys.platform == "darwin":
            subprocess.run(["open", "-R", str(signed[0])], check=False)

    # ==================================================================
    # settings, stamp name, templates (M4)
    # ==================================================================
    def _apply_settings(self):
        s = self.settings
        self.location_edit.setText(s.location)
        self.contact_edit.setText(s.contact)
        if s.location or s.contact:
            self._set_details(True)
        self.stamp_cb.setChecked(s.stamp_visible)
        self.same_cb.setChecked(s.same_placement)
        self._fill_templates()
        self._show_output()

    def _save_settings(self):
        try:
            settingsmod.save(self.settings, self.settings_path)
        except OSError as e:
            self.statusBar().showMessage(f"Podešavanja nisu sačuvana: {e}")

    def _output_text(self) -> str:
        s = self.settings
        where = "pored originala" if not s.out_dir else f"u {Path(s.out_dir).name}/"
        return f"{where} (…{s.suffix}.pdf)"

    def _show_output(self):
        self.output_label.setText(f"Potpisani fajlovi: {self._output_text()}")

    def open_settings(self):
        if self.busy:
            return
        dlg = SettingsDialog(self.settings, self)
        if self._run_dialog(dlg):
            self.settings = dlg.result_settings()
            self._save_settings()
            self._fill_templates()
            self._show_output()
            self._update_caption()

    def _cert(self) -> dict:
        return (self.opened or {}).get("cert") or {}

    def _caption_name(self) -> str | None:
        cert = self._cert()
        if not cert.get("cn"):
            return None
        return stamp.styled_name(cert["cn"], self.settings.name_script, self.settings.name_case)

    def _fill_templates(self):
        self.template_box.blockSignals(True)
        self.template_box.clear()
        self.template_box.addItem("Šablon: ručno", None)
        for t in self.settings.templates:
            self.template_box.addItem(f"Šablon: {t['name']}", t["name"])
        self.template_box.setEnabled(bool(self.settings.templates))
        self.template_box.blockSignals(False)

    def _on_template_chosen(self, index):
        name = self.template_box.itemData(index)
        t = self.settings.template(name) if name else None
        if t is None or self.current is None:
            return
        self.template_box.setCurrentIndex(index)
        box = tuple(t["box"])
        if self.same_cb.isChecked():
            self.global_place = {"page": t["page"], "box": box}
            self._go(self._page_for(self.current))
        else:
            page = self.page_count - 1 if t["page"] == "last" else t["page"]
            self.current.page, self.current.box = page, box
            self._go(page)
            if self.page_index != page:  # the template's page is not in this file
                self.current.page, self.current.box = None, None
                self._message(QMessageBox.Warning, "Šablon",
                              f"Ovaj fajl nema stranu {page + 1}.")
        self._refresh_page()
        self._update_sign()

    def _save_template(self):
        box = self._box_here()
        if box is None:
            return
        name = self._ask_text("Sačuvaj šablon", "Naziv šablona (npr. „Ugovor – poslednja strana“):")
        if not name or not name.strip():
            return
        name = " ".join(name.split())[:40]
        if self.settings.template(name) is not None:
            if self._message(QMessageBox.Question, "Šablon već postoji",
                             f"Zameniti šablon „{name}“?", QMessageBox.Yes | QMessageBox.No,
                             QMessageBox.No) != QMessageBox.Yes:
                return
        page = "last" if self.page_index == self.page_count - 1 else self.page_index
        self.settings.set_template(name, page, box)
        self._save_settings()
        self._fill_templates()
        self.template_box.setCurrentIndex(self.template_box.findData(name))

    def _ask_text(self, title: str, label: str) -> str | None:
        value, ok = QInputDialog.getText(self, title, label)
        return value if ok else None

    def _run_dialog(self, dlg: QDialog) -> bool:
        return dlg.exec() == QDialog.Accepted

    # Every dialog goes through these two, so tests can answer them.
    def _present(self, box: QMessageBox):
        """Show a prepared box modally; returns the clicked button."""
        box.exec()
        return box.clickedButton()

    def _message(self, icon, title, message, buttons=QMessageBox.Ok, default=QMessageBox.NoButton):
        # macOS ignores window titles on message boxes: the title is the
        # headline, the message goes below it.
        box = QMessageBox(icon, title, title, buttons, self)
        box.setInformativeText(message)
        if default != QMessageBox.NoButton:
            box.setDefaultButton(default)
        box.exec()
        return box.standardButton(box.clickedButton())

    def _set_busy(self, busy: bool):
        self.busy = busy
        for w in (self.add_btn, self.refresh_btn, self.device_box, self.remove_btn, self.stamp_cb,
                  self.logout_btn):
            w.setEnabled(not busy)
        self.same_cb.setEnabled(not busy and self.stamp_cb.isChecked())
        self._update_sign()

    # ==================================================================
    def closeEvent(self, e):
        if self.busy:
            self._message(QMessageBox.Information, "Potpisivanje je u toku",
                          "Sačekajte da se potpisivanje završi, ili ga prekinite.")
            e.ignore()
            return
        self._save_settings()
        self.guard.disarm()
        self._scan_after_close = False         # Osveži just before quitting: no new scan
        if self._scan is not None:
            self._scan.wait(5000)
        QMetaObject.invokeMethod(self.ctl, "close", Qt.BlockingQueuedConnection)
        self.ctl_thread.quit()
        self.ctl_thread.wait(5000)
        self.preflight.stop()
        self.view.clear()              # releases the open PDF
        e.accept()
