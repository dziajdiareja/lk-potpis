"""The signing sheet and the settings dialog."""

import copy
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QApplication,
    QButtonGroup, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout,
    QFrame, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QPushButton, QRadioButton, QVBoxLayout,
)

from .. import __version__, stamp
from .. import settings as settingsmod
from . import text
from .guard import IDLE_MINUTES
from .keyboard import SecureInput


class SignSheet(QDialog):
    """The moment of signing: what is about to be signed, as whom, where the
    signed files go, and the PIN. Opened by "Potpiši"; on macOS it drops
    from the window's title bar. The PIN lives only here, and is handed
    over once with take_pin(), which clears the field.

    summary: list of (label, value) rows shown above the PIN.
    cert:    the signing certificate's event dict, or None if it can only
             be read after the PIN (then the saved name style is used).
    """

    def __init__(self, *, count: int, summary: list, cert: dict | None, stamp_on: bool,
                 name_style: tuple, needs_pin: bool, pin_state: str | None, parent=None):
        super().__init__(parent)
        self.setObjectName("signSheet")
        self.setWindowTitle("Potpisivanje")
        self.setWindowModality(Qt.WindowModal)           # a sheet on macOS
        self.setMinimumWidth(460)
        self.needs_pin = needs_pin
        self.final_try = needs_pin and pin_state == "final_try"
        self.summary = list(summary)
        self._style = tuple(name_style)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 16)
        lay.setSpacing(10)

        head = QLabel(f"Potpisivanje: {text.files(count)}")
        f = head.font()
        f.setPointSizeF(f.pointSizeF() * 1.3)
        f.setBold(True)
        head.setFont(f)
        lay.addWidget(head)

        form = QFormLayout()
        form.setHorizontalSpacing(16)
        form.setLabelAlignment(Qt.AlignLeft)
        self.name_box = None
        self._current = None
        if stamp_on:
            if cert:
                choices = stamp.name_choices(cert["cn"])
                current = self._current = stamp.styled_name(cert["cn"], *self._style)
                if len(choices) > 1:
                    self.name_box = QComboBox()
                    for c in choices:
                        self.name_box.addItem(c["text"], (c["script"], c["case"]))
                    self.name_box.setCurrentIndex(max(0, self.name_box.findText(current)))
                    self.name_box.setToolTip("Ime je uvek iz sertifikata; birate samo kako je napisano.")
                    form.addRow("Ime na potpisu", self.name_box)
                else:
                    form.addRow("Ime na potpisu", QLabel(current))
            else:
                form.addRow("Ime na potpisu", _muted("iz sertifikata (čita se posle unosa PIN-a)"))
        for label, value in summary:
            v = QLabel(value)
            v.setWordWrap(True)
            form.addRow(label, v)
        lay.addLayout(form)

        self.pin_edit = None
        self.final_cb = None
        self.secure_input = None
        if needs_pin:
            lay.addSpacing(4)
            lay.addWidget(QLabel("PIN"))
            self.pin_edit = QLineEdit()
            self.pin_edit.setEchoMode(QLineEdit.Password)
            self.pin_edit.setMinimumHeight(32)
            pf = self.pin_edit.font()
            pf.setPointSizeF(pf.pointSizeF() * 1.25)
            self.pin_edit.setFont(pf)
            self.pin_edit.textChanged.connect(self._update)
            # Other apps cannot read the keystrokes while the field has focus.
            self.secure_input = SecureInput(self)
            self.pin_edit.installEventFilter(self.secure_input)
            lay.addWidget(self.pin_edit)
            # Typed blind, so say when it holds anything but digits: the usual
            # cause is a keyboard switched to another layout, and a wrong PIN
            # costs one of three tries.
            self.pin_warn = QLabel(text.PIN_NOT_DIGITS)
            self.pin_warn.setWordWrap(True)
            self.pin_warn.setStyleSheet("color: #a06000")
            self.pin_warn.setVisible(False)
            lay.addWidget(self.pin_warn)
            lay.addWidget(_muted("Unosi se jednom: sledeća potpisivanja ne traže PIN dok se ne "
                                 "odjavite, ne zaključate ekran ili "
                                 f"{IDLE_MINUTES} minuta ne potpisujete. PIN se nigde ne čuva."))
            if pin_state == "low":
                warn = QLabel(text.PIN_STATE["low"][0])
                warn.setStyleSheet("color: #a06000")
                lay.addWidget(warn)
            if self.final_try:
                box = QFrame()
                box.setObjectName("finalTry")
                box.setStyleSheet("#finalTry { border: 1px solid #c62828; border-radius: 6px; "
                                  "background: rgba(198, 40, 40, 0.08); }")
                bl = QVBoxLayout(box)
                msg = QLabel(text.FINAL_TRY_SHEET)
                msg.setWordWrap(True)
                msg.setStyleSheet("color: #b71c1c")
                bl.addWidget(msg)
                self.final_cb = QCheckBox(text.FINAL_TRY_ACK)
                self.final_cb.toggled.connect(self._update)
                bl.addWidget(self.final_cb)
                lay.addWidget(box)
        else:
            lay.addWidget(_muted("Prijavljeni ste: PIN nije potreban."))

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.ok_btn = buttons.button(QDialogButtonBox.Ok)
        self.ok_btn.setText("Potpiši")
        self.ok_btn.setDefault(True)
        buttons.button(QDialogButtonBox.Cancel).setText("Odustani")
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        lay.addSpacing(6)
        lay.addWidget(buttons)
        self._update()
        if self.pin_edit is not None:
            self.pin_edit.setFocus()

    def _ready(self) -> bool:
        if self.needs_pin and not self.pin_edit.text():
            return False
        return not self.final_try or self.final_cb.isChecked()

    def _update(self, *_):
        self.ok_btn.setEnabled(self._ready())
        if self.pin_edit is not None:
            pin = self.pin_edit.text()
            self.pin_warn.setVisible(bool(pin) and not (pin.isascii() and pin.isdigit()))

    def _accept(self):
        if self._ready():
            self.accept()

    def done(self, r):
        if self.secure_input is not None:
            self.secure_input.disable()
        if r != QDialog.Accepted and self.pin_edit is not None:
            self.pin_edit.clear()        # cancelled: nothing kept
        super().done(r)

    def name_style(self) -> tuple:
        """The chosen (script, case). If the text shown is the one the saved
        choice gives, the saved choice stays: two choices can read the same
        for one name (all capitals already) and differ for another."""
        if self.name_box is None or self.name_box.currentText() == self._current:
            return self._style
        return self.name_box.currentData()

    def confirmed_final_try(self) -> bool:
        return bool(self.final_cb and self.final_cb.isChecked())

    def take_pin(self) -> str:
        """The PIN, once: the field is cleared as it is handed over."""
        if self.pin_edit is None:
            return ""
        pin = self.pin_edit.text()
        self.pin_edit.clear()
        return pin


class AboutDialog(QDialog):
    """O aplikaciji: who made it, that it is free and given as is, and where
    businesses can ask for support. Links open in the browser / Mail."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("O aplikaciji")
        lay = QVBoxLayout(self)
        lay.setSpacing(8)
        icon = QApplication.windowIcon()
        if not icon.isNull():
            pic = QLabel()
            pic.setPixmap(icon.pixmap(64, 64))
            pic.setAlignment(Qt.AlignHCenter)
            lay.addWidget(pic)
        title = QLabel(f"<b>QES potpisivanje</b><br>Verzija {__version__}")
        title.setAlignment(Qt.AlignHCenter)
        lay.addWidget(title)
        lay.addWidget(_wrapped(text.ABOUT_WHAT))
        site = text.MAKER_SITE.removeprefix("https://")
        self.maker = _link(f"Izrada: <b>{text.MAKER}</b> · "
                           f"<a href=\"{text.MAKER_SITE}\">{site}</a>")
        lay.addWidget(self.maker)
        lay.addSpacing(4)
        lay.addWidget(_wrapped(text.ABOUT_FREE))
        lay.addWidget(_wrapped(text.ABOUT_AS_IS))
        mail = f"<a href=\"mailto:{text.CONTACT}\">{text.CONTACT}</a>"
        self.contact = _link(text.ABOUT_BUSINESS.format(contact=mail))
        lay.addWidget(self.contact)
        lay.addSpacing(4)
        lay.addWidget(_muted(text.ABOUT_OFFLINE))
        lay.addWidget(_muted(text.ABOUT_NOT_MUP))
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.button(QDialogButtonBox.Ok).setText("U redu")
        buttons.accepted.connect(self.accept)
        lay.addSpacing(6)
        lay.addWidget(buttons)
        self.setFixedWidth(420)


def _wrapped(s: str) -> QLabel:
    label = QLabel(s)
    label.setWordWrap(True)
    return label


def _link(html_text: str) -> QLabel:
    label = QLabel(html_text)
    label.setWordWrap(True)
    label.setTextFormat(Qt.RichText)
    label.setOpenExternalLinks(True)
    return label


def _muted(s: str) -> QLabel:
    label = QLabel(s)
    label.setWordWrap(True)
    label.setStyleSheet("color: gray")
    return label


class SettingsDialog(QDialog):
    """Podešavanja: where signed files go, the suffix, placement templates,
    and the (not yet available) timestamp. Works on a copy; result_settings()
    gives it back."""

    def __init__(self, current: settingsmod.Settings, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Podešavanja")
        self.setMinimumWidth(560)
        self.s = copy.deepcopy(current)
        lay = QVBoxLayout(self)

        out = QGroupBox("Potpisani fajlovi")
        ol = QVBoxLayout(out)
        self.next_to = QRadioButton("Pored originala")
        self.to_folder = QRadioButton("U jedan folder:")
        group = QButtonGroup(self)
        group.addButton(self.next_to)
        group.addButton(self.to_folder)
        ol.addWidget(self.next_to)
        row = QHBoxLayout()
        row.addWidget(self.to_folder)
        self.folder_label = QLabel(self.s.out_dir or "(nije izabran)")
        self.folder_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        row.addWidget(self.folder_label, 1)
        choose = QPushButton("Izaberi…")
        choose.clicked.connect(self._choose_folder)
        row.addWidget(choose)
        ol.addLayout(row)
        (self.to_folder if self.s.out_dir else self.next_to).setChecked(True)
        srow = QHBoxLayout()
        srow.addWidget(QLabel("Nastavak imena:"))
        self.suffix = QLineEdit(self.s.suffix)
        self.suffix.setMaximumWidth(160)
        self.suffix.textChanged.connect(self._preview)
        srow.addWidget(self.suffix)
        self.example = QLabel("")
        self.example.setStyleSheet("color: gray")
        srow.addWidget(self.example, 1)
        ol.addLayout(srow)
        lay.addWidget(out)

        tpl = QGroupBox("Šabloni pozicije potpisa")
        tl = QVBoxLayout(tpl)
        self.templates = QListWidget()
        for t in self.s.templates:
            page = "poslednja strana" if t["page"] == "last" else f"strana {t['page'] + 1}"
            item = QListWidgetItem(f"{t['name']}    ({page})")
            item.setData(Qt.UserRole, t["name"])
            self.templates.addItem(item)
        tl.addWidget(self.templates)
        remove = QPushButton("Obriši izabrani šablon")
        remove.clicked.connect(self._remove_template)
        tl.addWidget(remove, alignment=Qt.AlignRight)
        lay.addWidget(tpl)

        tsa = QGroupBox("Vremenski žig")
        tsl = QVBoxLayout(tsa)
        self.tsa_cb = QCheckBox("Dodaj vremenski žig")
        self.tsa_cb.setEnabled(False)
        tsl.addWidget(self.tsa_cb)
        tsl.addWidget(_muted(text.TSA_TOOLTIP))
        lay.addWidget(tsa)

        self.problem = QLabel("")
        self.problem.setStyleSheet("color: #b00")
        self.problem.setWordWrap(True)
        lay.addWidget(self.problem)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Sačuvaj")
        buttons.button(QDialogButtonBox.Cancel).setText("Odustani")
        buttons.accepted.connect(self._accept)
        buttons.rejected.connect(self.reject)
        lay.addWidget(buttons)
        self._preview()

    def _choose_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Folder za potpisane fajlove",
                                                  self.s.out_dir or str(Path.home()))
        if folder:
            self.set_folder(folder)

    def set_folder(self, folder: str | None):
        self.s.out_dir = folder
        self.folder_label.setText(folder or "(nije izabran)")
        (self.to_folder if folder else self.next_to).setChecked(True)

    def _preview(self):
        self.example.setText(f"npr. ugovor.pdf → ugovor{self.suffix.text()}.pdf")

    def _remove_template(self):
        for item in self.templates.selectedItems():
            self.s.remove_template(item.data(Qt.UserRole))
            self.templates.takeItem(self.templates.row(item))

    def _accept(self):
        problem = settingsmod.suffix_problem(self.suffix.text())
        if problem:
            self.problem.setText(problem)
            return
        if self.to_folder.isChecked():
            if not self.s.out_dir:
                self.problem.setText("Izaberite folder, ili „Pored originala“.")
                return
            if not Path(self.s.out_dir).is_dir():
                self.problem.setText("Izabrani folder ne postoji.")
                return
        else:
            self.s.out_dir = None
        self.s.suffix = self.suffix.text()
        self.accept()

    def result_settings(self) -> settingsmod.Settings:
        return self.s
