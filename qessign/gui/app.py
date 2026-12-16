"""Entry point: python -m qessign.gui"""

import logging
import sys

from PySide6.QtWidgets import QApplication

from .window import MainWindow


def main(argv=None):
    # pyHanko and pypdf log warnings quoting signers' full certificate
    # subjects (name and ID number); the window reports what matters.
    for name in ("pyhanko", "pyhanko_certvalidator", "pypdf"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    app = QApplication(sys.argv if argv is None else argv)
    app.setApplicationName("QES potpisivanje")
    app.setOrganizationName("QESSigner")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
