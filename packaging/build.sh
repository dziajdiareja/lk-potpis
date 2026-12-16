#!/bin/bash
# Builds "packaging/dist/QES potpisivanje.app" and the DMG next to it.
#
#   packaging/build.sh            app + DMG
#   packaging/build.sh --no-dmg   app only
#   PY=/path/to/python packaging/build.sh   build with another environment
#
# The DMG step lays out the window through Finder (create-dmg uses
# AppleScript): macOS asks once to allow controlling Finder, and a Finder
# window opens and closes by itself.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PY:-.venv/bin/python}"
PY="$(cd "$(dirname "$PY")" && pwd)/$(basename "$PY")"
VERSION=$("$PY" -c 'import qessign; print(qessign.__version__)')
APP="packaging/dist/QES potpisivanje.app"
DMG="packaging/dist/QES-potpisivanje-$VERSION.dmg"

if [[ ! -f vendor/libsrb-id-pkcs11.dylib ]]; then
    echo "== card driver (from source)"
    packaging/build_driver.sh
fi

echo "== icon and DMG artwork"
"$PY" packaging/make_icon.py
"$PY" packaging/dmg_assets.py

echo "== app $VERSION"
(cd packaging && "$PY" -m PyInstaller --noconfirm --clean --log-level WARN \
    --distpath dist --workpath build/pyi qessign.spec)

echo "== minimum macOS"
"$PY" packaging/macos_floor.py "$APP" --set
codesign --verify --deep --strict "$APP"
echo "signature: valid (ad hoc)"

if [[ "${1:-}" == "--no-dmg" ]]; then
    echo "done: $APP"
    exit 0
fi

echo "== DMG"
STAGE="packaging/build/dmg-src"
rm -rf "$STAGE" "$DMG"
mkdir -p "$STAGE"
ditto "$APP" "$STAGE/QES potpisivanje.app"      # keeps symlinks and signatures
# Positions match APP_POS / LINK_POS / PDF_POS in packaging/dmg_assets.py.
create-dmg \
    --volname "QES potpisivanje" \
    --background packaging/build/dmg/background.tiff \
    --window-pos 200 120 --window-size 660 440 \
    --icon-size 100 --text-size 12 \
    --icon "QES potpisivanje.app" 165 125 --hide-extension "QES potpisivanje.app" \
    --app-drop-link 495 125 \
    --add-file "Uputstvo.pdf" packaging/build/dmg/Uputstvo.pdf 580 345 \
    "$DMG" "$STAGE"
hdiutil verify "$DMG" >/dev/null && echo "DMG verified"
echo "done: $DMG ($(du -h "$DMG" | cut -f1))"
