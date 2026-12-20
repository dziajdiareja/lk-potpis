# Third-party notices

QES potpisivanje is MIT-licensed (see `LICENSE`). The macOS app bundles the
components below, each under its own licence. The versions are the ones the
2.0.2 release is built with (`requirements.txt`, `requirements-build.txt`,
`packaging/build_driver.sh`). The licence of each Python package was read from
its installed package metadata. The full licence texts are in `LICENSES/`, and
the app carries a copy in `Contents/Resources/`.

## Qt and Qt for Python (LGPL-3.0)

| Component | Version | Licence |
|---|---|---|
| PySide6-Essentials (Qt for Python) | 6.12.1 | LGPL-3.0-only (or GPL-2.0-only / GPL-3.0-only) |
| shiboken6 | 6.12.1 | LGPL-3.0-only (or GPL-2.0-only / GPL-3.0-only) |
| Qt (QtCore, QtGui, QtWidgets, QtDBus, QtNetwork, QtOpenGL, QtSvg and their plugins) | 6.12.1 | LGPL-3.0-only |

This app uses Qt and Qt for Python under the GNU Lesser General Public License
version 3. The texts are in `LICENSES/LGPL-3.0.txt` and
`LICENSES/GPL-3.0.txt`. LGPL-3.0 builds on GPL-3.0, so both are included.

- The libraries are unmodified copies of the official PyPI wheels. They sit
  as separate, replaceable files inside the app (`Contents/Frameworks/PySide6`,
  `Contents/Frameworks/shiboken6`). The app is a folder bundle, not a single
  executable, so you can swap them for your own build of the same version.
  The app's own code is available here, so you can rebuild it against a
  modified Qt as well.
- Source code: Qt 6.12.1 at https://download.qt.io/official_releases/qt/6.12/6.12.1/,
  Qt for Python 6.12.1 at
  https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/
  (repository: https://code.qt.io/cgit/pyside/pyside-setup.git/).
- Qt itself includes third-party code under its own licences, listed by
  The Qt Company at https://doc.qt.io/qt-6/licenses-used-in-qt.html.

Qt is a trademark of The Qt Company Ltd.

## Python packages

| Package | Version | Licence |
|---|---|---|
| pyHanko | 0.37.0 | MIT |
| pyhanko-certvalidator | 0.32.0 | MIT |
| python-pkcs11 | 0.9.5 | MIT |
| cryptography | 50.0.1 | Apache-2.0 OR BSD-3-Clause |
| asn1crypto | 1.5.1 | MIT |
| oscrypto | 1.3.0 | MIT |
| pypdf | 6.21.4 | BSD-3-Clause |
| fonttools | 4.64.0 | MIT |
| uharfbuzz (includes HarfBuzz 14.2.1) | 0.55.0 | Apache-2.0; HarfBuzz under the "Old MIT" licence (`LICENSES/harfbuzz/`) |
| pypdfium2 (includes PDFium) | 5.15.2 | BSD-3-Clause and Apache-2.0; PDFium and its build dependencies under their own licences (`LICENSES/pypdfium2/`) |
| lxml | 6.1.2 | BSD-3-Clause |
| aiohttp | 3.14.3 | Apache-2.0 AND MIT |
| aiohappyeyeballs | 2.7.1 | PSF-2.0 |
| aiosignal | 1.4.0 | Apache-2.0 |
| attrs | 26.1.0 | MIT |
| certifi | 2026.7.22 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| frozenlist | 1.8.0 | Apache-2.0 |
| idna | 3.19 | BSD-3-Clause |
| multidict | 6.7.1 | Apache-2.0 |
| propcache | 0.5.2 | Apache-2.0 |
| pycparser | 3.0 | BSD-3-Clause |
| typing_extensions | 4.16.0 | PSF-2.0 |
| tzlocal | 5.4.4 | MIT |
| uritools | 6.1.3 | MIT |
| yarl | 1.24.5 | Apache-2.0 |
| setuptools | (bundled by PyInstaller) | MIT |

These are the direct dependencies in `requirements.txt` and the packages they
pull in. pyHanko's network dependencies (aiohttp and others) are bundled
because pyHanko imports them, but the app makes no network connections.

certifi is under MPL-2.0. It is included unmodified, and its source is at
https://github.com/certifi/python-certifi.

## Runtime and system libraries

| Component | Version | Licence |
|---|---|---|
| CPython | 3.12 | PSF License (`LICENSES/Python/`) |
| OpenSSL (libssl, libcrypto) | 3.6.3 | Apache-2.0 (`LICENSES/OpenSSL/`) |
| XZ Utils (liblzma) | 5.8.4 | 0BSD (`LICENSES/xz/`) |
| mpdecimal (libmpdec) | 4.0.1 | BSD-2-Clause (`LICENSES/mpdecimal/`) |
| PyInstaller bootloader | 6.22.3 | GPL-2.0-or-later with the PyInstaller bootloader exception, which allows distributing the bundled app under any licence (`LICENSES/pyinstaller/`) |

The Python runtime and the three C libraries come from the Python
installation the app is built with (Homebrew's `python@3.12` for the 2.0.2
release).

## Card driver

| Component | Version | Licence |
|---|---|---|
| srb-id-pkcs11 (PKCS#11 module for the Serbian ID card) | 0.5.0, commit d9c2d1be431aefac56e3a933360320a018548e50 | The Unlicense (public domain) (`LICENSES/srb-id-pkcs11/`) |

Source: https://github.com/ubavic/srb-id-pkcs11. The driver is built from that
source by `packaging/build_driver.sh` with Zig 0.16.0, with one small build-file
change (documented in the script) so it can target an older macOS.

## Font

| Component | Version | Licence |
|---|---|---|
| DejaVu Sans | 2.35 | Bitstream Vera and Arev font licences; DejaVu changes public domain (`fonts/LICENSE-DejaVu.txt`) |

`fonts/DejaVuSans-upem1000.ttf` is the same font rescaled to 1000 units per em
(see `fonts/README.md`). The licence allows this, and the font keeps its name.

## Certificates

`certs/` holds the public CA certificates of the MUP RS certification
authority (Sertifikaciono telo MUP RS): MUP Root CA 4, MUP Gradjani CA 4 and
MUP Stranci CA 4, published by the Ministry of Interior at
http://ca.mup.gov.rs/, and of the Pošta certification authority
(Sertifikaciono telo Pošte): Pošta Srbije CA Root, Pošta Srbije CA 1,
Pošta Srbije CA Root 2026 and Pošta Srbije CA 2, published at
https://www.ca.posta.rs/ca-sertifikati/. They are included so that
signatures carry their full certificate chain. `trust/serbian_roots.pem` holds CA certificates taken from
the Republic of Serbia's Trusted List
(https://www.mit.gov.rs/TrustedList/TSL-RS.xml). Public CA certificates are
published to be distributed and relied on. This project is not affiliated
with, or endorsed by, the Ministry of Interior or any certification authority.
