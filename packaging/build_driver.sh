#!/bin/bash
# Build the MUP card driver (srb-id-pkcs11) from pinned upstream source, for an
# older macOS than the prebuilt release (which is built natively on a macOS 26
# runner and so says "minos 26.4").
#
#   packaging/build_driver.sh                 # macOS 13.0 target
#   MACOS_TARGET=14.0 packaging/build_driver.sh
#
# Everything downloaded stays in WORK (default ~/build/qessign-driver), outside
# the repo. Output: vendor/libsrb-id-pkcs11.arm.<ver>.dylib plus the
# unversioned symlink vendor/libsrb-id-pkcs11.dylib that the app loads
# (vendor/ is gitignored). packaging/build.sh runs this when the driver is
# missing.
#
# Needs Xcode or the Command Line Tools (for the macOS SDK), curl, git, shasum.
set -euo pipefail

MACOS_TARGET="${MACOS_TARGET:-13.0}"
WORK="${WORK:-$HOME/build/qessign-driver}"

# Pinned toolchain: the version upstream's release.yml uses at the tag below.
ZIG_VERSION="0.16.0"
ZIG_SHA256="b23d70deaa879b5c2d486ed3316f7eaa53e84acf6fc9cc747de152450d401489"  # zig-aarch64-macos-0.16.0.tar.xz, from ziglang.org/download/index.json

# Pinned driver source. The pcsc-z dependency is pinned by hash in its build.zig.zon.
SRB_REPO="https://github.com/ubavic/srb-id-pkcs11"
SRB_TAG="v0.5.0"
SRB_COMMIT="d9c2d1be431aefac56e3a933360320a018548e50"
SRB_VERSION="${SRB_TAG#v}"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$REPO/vendor"

mkdir -p "$WORK" "$OUT"
cd "$WORK"

# 1. Zig, checksum-verified.
ZIG_DIR="$WORK/zig-dl/zig-aarch64-macos-$ZIG_VERSION"
if [ ! -x "$ZIG_DIR/zig" ]; then
    mkdir -p zig-dl
    curl -sSfL "https://ziglang.org/download/$ZIG_VERSION/zig-aarch64-macos-$ZIG_VERSION.tar.xz" -o zig-dl/zig.tar.xz
    echo "$ZIG_SHA256  zig-dl/zig.tar.xz" | shasum -a 256 -c
    tar -xJf zig-dl/zig.tar.xz -C zig-dl
fi
ZIG="$ZIG_DIR/zig"
[ "$("$ZIG" version)" = "$ZIG_VERSION" ]

# 2. Source at the pinned tag, and the tag must still point at the pinned commit.
[ -d srb-id-pkcs11 ] || git clone -q "$SRB_REPO" srb-id-pkcs11
git -C srb-id-pkcs11 fetch -q --tags
git -C srb-id-pkcs11 checkout -q -f "$SRB_TAG"
got="$(git -C srb-id-pkcs11 rev-parse HEAD)"
if [ "$got" != "$SRB_COMMIT" ]; then
    echo "error: $SRB_TAG is $got, expected $SRB_COMMIT" >&2
    exit 1
fi

# 3. Local patch: with an explicit target Zig skips its SDK detection, so add
#    the SDK's frameworks folder (for PCSC.framework) when --sysroot is given.
python3 -I - srb-id-pkcs11/build.zig <<'EOF'
import sys
p = sys.argv[1]; s = open(p).read()
old = '    mod.addImport("pcsc", pcsc_mod);\n'
new = old + '''
    // QESsign: cross-targeting macOS (e.g. aarch64-macos.13.0) skips Zig's SDK detection,
    // so take PCSC.framework from the SDK given with --sysroot.
    if (b.sysroot) |sdk| if (target.result.os.tag == .macos) pcsc_mod.addSystemFrameworkPath(.{ .cwd_relative = b.pathJoin(&.{ sdk, "System/Library/Frameworks" }) });
'''
assert s.count(old) == 1, "build.zig changed upstream; review the patch"
open(p, "w").write(s.replace(old, new))
EOF

# 4. Build, with upstream's release flags plus the target.
SDK="$(xcrun --show-sdk-path)"
PREFIX="$WORK/out-$MACOS_TARGET"
rm -rf "$PREFIX"
(cd srb-id-pkcs11 && ZIG_GLOBAL_CACHE_DIR="$WORK/zig-cache" "$ZIG" build \
    -Doptimize=ReleaseSafe -Dcpu=baseline -Dtarget="aarch64-macos.$MACOS_TARGET" \
    --sysroot "$SDK" --prefix "$PREFIX")
git -C srb-id-pkcs11 checkout -q -- build.zig

BUILT="$OUT/libsrb-id-pkcs11.arm.$SRB_VERSION.dylib"
cp "$PREFIX/lib/libsrb-id-pkcs11.$SRB_VERSION.dylib" "$BUILT"
ln -sfn "libsrb-id-pkcs11.arm.$SRB_VERSION.dylib" "$OUT/libsrb-id-pkcs11.dylib"

# 5. Report.
echo
file "$BUILT"
echo "minos: $(otool -l "$BUILT" | awk '/LC_BUILD_VERSION/{f=1} f&&/minos/{print $2; exit}')"
otool -L "$BUILT" | tail -n +2
shasum -a 256 "$BUILT"
# srb-id-pkcs11 0.5.0 exports all 68 PKCS#11 v2.40 C_* functions.
n="$(nm -gU "$BUILT" | grep -c ' _C_')"
if [ "$n" != 68 ]; then
    echo "error: expected 68 C_* functions, found $n" >&2
    exit 1
fi
echo "68 C_* functions exported; installed as vendor/libsrb-id-pkcs11.dylib"
