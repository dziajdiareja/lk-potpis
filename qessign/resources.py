"""Bundled files and per-user locations."""

import os
import sys
from pathlib import Path

# In the .app (PyInstaller), the bundled files sit next to the code under
# sys._MEIPASS; from a source checkout, at the repository root.
FROZEN = bool(getattr(sys, "frozen", False))
ROOT = Path(sys._MEIPASS) if FROZEN else Path(__file__).resolve().parent.parent

# The switch that makes the app's own binary run as the signing worker.
WORKER_FLAG = "--qessign-worker"


def worker_command() -> list[str]:
    """How to start the signing worker: the app binary with WORKER_FLAG in
    the .app, `python -m qessign.worker` from source."""
    if FROZEN:
        return [sys.executable, WORKER_FLAG]
    return [sys.executable, "-m", "qessign.worker"]

# CA certificates embedded as the chain. Fingerprint-verified: check any new
# one against MUP's published fingerprint before adding it.
CERTS_DIR = ROOT / "certs"

# DejaVu Sans rescaled to 1000 units per em. pyHanko 0.37 writes glyph
# widths in raw font units, so a 2048-upem font draws the stamp stretched.
FONT = ROOT / "fonts" / "DejaVuSans-upem1000.ttf"

# PKCS#11 modules. The MUP one is our arm64 build of srb-id-pkcs11; SafeSign
# ships inside its own app bundle. Always the unversioned symlink.
MUP_MODULE = ROOT / "vendor" / "libsrb-id-pkcs11.dylib"
SAFESIGN_MODULE = Path("/Applications/tokenadmin.app/Contents/Frameworks/libaetpkss.dylib")

DEFAULT_SUFFIX = "_potpisan"


def app_home() -> Path:
    """Per-user data folder. QESSIGN_HOME overrides it (tests)."""
    override = os.environ.get("QESSIGN_HOME")
    if override:
        return Path(override)
    return Path.home() / "Library" / "Application Support" / "QESSigner"


def audit_log_path() -> Path:
    return app_home() / "log" / "signing.jsonl"


# Validation trust store for signatures already in a document: the Serbian
# Trusted List snapshot (see trust/README.md). Not the signing chain above.
TRUST_DIR = ROOT / "trust"


def user_trust_dir() -> Path:
    """Extra .pem roots the user drops in, read at start-up."""
    return app_home() / "trust"
