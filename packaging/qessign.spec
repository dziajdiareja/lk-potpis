# PyInstaller spec for the macOS app: arm64, one folder inside the .app,
# ad-hoc signed. Build with packaging/build.sh, which also makes the DMG.
#
#   QES potpisivanje.app/Contents/
#     MacOS/qessign            the window, and with --qessign-worker the worker
#     Frameworks/              Python, Qt, the PKCS#11 driver (vendor/)
#     Resources/               certs/, trust/, fonts/ (+ licence), icon

import shutil
import sys
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
sys.path.insert(0, str(ROOT))
from qessign import __version__  # noqa: E402

# The driver under its unversioned name, which resources.MUP_MODULE uses.
stage = Path(workpath) / "stage"
stage.mkdir(parents=True, exist_ok=True)
driver = stage / "libsrb-id-pkcs11.dylib"
shutil.copy2(ROOT / "vendor" / "libsrb-id-pkcs11.arm.0.5.0.dylib", driver)

a = Analysis(
    [str(ROOT / "packaging" / "qessign_app.py")],
    pathex=[str(ROOT)],
    binaries=[(str(driver), "vendor")],
    datas=[
        (str(ROOT / "certs" / "*.pem"), "certs"),
        (str(ROOT / "trust" / "serbian_roots.pem"), "trust"),
        (str(ROOT / "trust" / "SNAPSHOT"), "trust"),
        (str(ROOT / "trust" / "README.md"), "trust"),
        (str(ROOT / "fonts" / "DejaVuSans-upem1000.ttf"), "fonts"),
        (str(ROOT / "fonts" / "LICENSE-DejaVu.txt"), "fonts"),
        # Licences: ours, the notices, and every third-party text they cite.
        (str(ROOT / "LICENSE"), "."),
        (str(ROOT / "THIRD_PARTY_NOTICES.md"), "."),
        (str(ROOT / "LICENSES"), "LICENSES"),
    ],
    hiddenimports=[],
    excludes=["tkinter", "tests", "matplotlib", "numpy", "PIL", "IPython"],
    noarchive=False,
)
# Qt pieces the app never uses: the virtual-keyboard input plugin (it drags
# in QtQuick and QtQml) and the PDF image-format plugin with QtPdf (pages
# are rendered by pypdfium2). About 25 MB.
UNUSED_QT = {"QtVirtualKeyboard", "QtVirtualKeyboardQml", "QtQuick", "QtQml", "QtQmlModels",
             "QtQmlMeta", "QtQmlWorkerScript", "QtPdf"}
UNUSED_PLUGINS = {"libqtvirtualkeyboardplugin.dylib", "libqpdf.dylib"}


def _used(entry):
    parts = Path(entry[0]).parts
    # a framework's files, or PyInstaller's top-level shortcut named after it
    if any(p in UNUSED_QT or p.removesuffix(".framework") in UNUSED_QT for p in parts):
        return False
    return parts[-1] not in UNUSED_PLUGINS


a.binaries = [b for b in a.binaries if _used(b)]
a.datas = [d for d in a.datas if _used(d)]
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="qessign",
    console=False,
    argv_emulation=False,
    target_arch="arm64",
    codesign_identity=None,          # ad-hoc
    entitlements_file=None,
    icon=str(ROOT / "packaging" / "build" / "QESsign.icns"),
)
coll = COLLECT(exe, a.binaries, a.datas, name="qessign")
app = BUNDLE(
    coll,
    name="QES potpisivanje.app",
    icon=str(ROOT / "packaging" / "build" / "QESsign.icns"),
    bundle_identifier="com.nemalena.qessign",
    version=__version__,
    info_plist={
        "CFBundleName": "QES potpisivanje",
        "CFBundleDisplayName": "QES potpisivanje",
        "CFBundleShortVersionString": __version__,
        "CFBundleVersion": __version__,
        "LSMinimumSystemVersion": "14.4",       # what this Qt build requires
        "NSHighResolutionCapable": True,
        "LSApplicationCategoryType": "public.app-category.productivity",
        "NSHumanReadableCopyright": "© 2026 Nemalena (nemalena.com)",
    },
)
