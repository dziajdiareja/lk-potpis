"""Settings and memory (milestone M4), as one JSON file in the app's folder.

  suffix, out_dir        where signed files go
  location, contact      last-used signature details; empty until the
                         person types them.
                         Svrha / Razlog is not kept: it belongs to one
                         document, and a stale one would go into the stamp.
  stamp_visible,         window toggles, remembered
  same_placement
  name_script,           how the name from the certificate is written on
  name_case              the stamp; never a typed name
  templates              saved stamp placements: name, page ("last" or a
                         0-based index), box in PDF points

The file is read leniently: a missing, damaged or partly wrong file never
stops the app. Wrong values fall back to defaults one by one, and a file
that is not JSON at all is kept aside as settings.json.bad for a look.
Writes are atomic: temp file, fsync, rename.
"""

import json
import os
import re
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from . import resources, stamp

SCHEMA = 1
MAX_SUFFIX = 40


@dataclass
class Settings:
    suffix: str = resources.DEFAULT_SUFFIX
    out_dir: str | None = None
    location: str = ""
    contact: str = ""
    stamp_visible: bool = True
    same_placement: bool = True
    name_script: str = "original"
    name_case: str = "original"
    templates: list = field(default_factory=list)

    # ---- templates ---------------------------------------------------
    def template(self, name: str) -> dict | None:
        return next((t for t in self.templates if t["name"] == name), None)

    def set_template(self, name: str, page, box) -> None:
        name = name.strip()
        if not name:
            raise ValueError("template name is empty")
        entry = {"name": name, "page": page, "box": [round(float(v), 2) for v in box]}
        if not _valid_template(entry):
            raise ValueError("not a valid placement")
        self.templates = [t for t in self.templates if t["name"] != name] + [entry]

    def remove_template(self, name: str) -> None:
        self.templates = [t for t in self.templates if t["name"] != name]

    # ---- output ------------------------------------------------------
    def output_dir(self) -> Path | None:
        return Path(self.out_dir) if self.out_dir else None


def default_path() -> Path:
    return resources.app_home() / "settings.json"


# --------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------
def suffix_problem(suffix: str) -> str | None:
    """Why a suffix cannot be used, in Serbian, or None.

    Never empty: with outputs next to the originals, an empty suffix would
    give the output the original's name, and the original must never be
    touched."""
    if not suffix:
        return "Nastavak ne sme biti prazan (potpisani fajl bi dobio ime originala)."
    if len(suffix) > MAX_SUFFIX:
        return f"Nastavak može imati najviše {MAX_SUFFIX} znakova."
    if re.search(r'[/\\:*?"<>|\x00-\x1f]', suffix) or suffix.strip(" .") != suffix:
        return "Nastavak sme da sadrži samo slova, brojeve, crtice i donje crte."
    return None


def _valid_template(t) -> bool:
    try:
        box = [float(v) for v in t["box"]]
        page = t["page"]
        return (isinstance(t["name"], str) and t["name"].strip() != ""
                and (page == "last" or (isinstance(page, int) and not isinstance(page, bool) and page >= 0))
                and len(box) == 4 and box[0] < box[2] and box[1] < box[3])
    except (KeyError, TypeError, ValueError):
        return False


# --------------------------------------------------------------------------
# load / save
# --------------------------------------------------------------------------
def load(path: Path | None = None) -> Settings:
    path = Path(path or default_path())
    s = Settings()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return s
    except (OSError, ValueError):
        try:
            path.replace(path.with_name(path.name + ".bad"))
        except OSError:
            pass
        return s
    if not isinstance(raw, dict):
        return s

    for f in fields(Settings):
        if f.name not in raw:
            continue
        value = raw[f.name]
        if f.name in ("suffix",):
            if isinstance(value, str) and suffix_problem(value) is None:
                s.suffix = value
        elif f.name == "out_dir":
            if value is None or (isinstance(value, str) and value.strip()):
                s.out_dir = value
        elif f.name in ("location", "contact"):
            if isinstance(value, str):
                setattr(s, f.name, value)
        elif f.name in ("stamp_visible", "same_placement"):
            if isinstance(value, bool):
                setattr(s, f.name, value)
        elif f.name == "name_script":
            if value in stamp.SCRIPTS:
                s.name_script = value
        elif f.name == "name_case":
            if value in stamp.CASES:
                s.name_case = value
        elif f.name == "templates":
            if isinstance(value, list):
                seen, kept = set(), []
                for t in value:
                    if isinstance(t, dict) and _valid_template(t) and t["name"] not in seen:
                        seen.add(t["name"])
                        kept.append({"name": t["name"], "page": t["page"],
                                     "box": [float(v) for v in t["box"]]})
                s.templates = kept
    return s


def save(s: Settings, path: Path | None = None) -> None:
    path = Path(path or default_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    data = json.dumps({"schema": SCHEMA, **asdict(s)}, ensure_ascii=False, indent=2)
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
