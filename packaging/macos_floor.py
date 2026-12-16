"""The oldest macOS the built .app can run on: the highest LC_BUILD_VERSION
"minos" of any binary inside it. With --set, raises LSMinimumSystemVersion in
Info.plist to that (so an older Mac gets a clear "needs macOS X" from Finder
rather than a crash) and re-signs the bundle ad hoc, as any change to the
bundle requires.

    python packaging/macos_floor.py "packaging/dist/QES potpisivanje.app" [--set]
"""

import plistlib
import re
import subprocess
import sys
from pathlib import Path


def version(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def scan(app: Path) -> list[tuple[str, str]]:
    found = []
    for path in app.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        with open(path, "rb") as f:
            if f.read(4) not in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):   # Mach-O 64 / fat
                continue
        out = subprocess.run(["otool", "-l", str(path)], capture_output=True, text=True).stdout
        mins = re.findall(r"minos (\d+(?:\.\d+)+)", out)
        if mins:
            found.append((max(mins, key=version), str(path.relative_to(app))))
    return found


def main():
    app = Path(sys.argv[1])
    found = scan(app)
    floor = max((v for v, _ in found), key=version)
    print(f"oldest macOS this build runs on: {floor} ({len(found)} binaries checked)")
    for v, p in sorted((x for x in found if x[0] == floor), key=lambda x: x[1])[:8]:
        print(f"  needs {v}: {p}")
    if "--set" in sys.argv:
        plist = app / "Contents" / "Info.plist"
        info = plistlib.loads(plist.read_bytes())
        declared = info.get("LSMinimumSystemVersion", "0")
        if version(floor) > version(declared):
            info["LSMinimumSystemVersion"] = floor
            plist.write_bytes(plistlib.dumps(info))
            subprocess.run(["codesign", "--force", "--sign", "-", str(app)], check=True)
            print(f"LSMinimumSystemVersion {declared} -> {floor}; re-signed ad hoc")
        else:
            print(f"LSMinimumSystemVersion {declared} already covers it")


if __name__ == "__main__":
    main()
