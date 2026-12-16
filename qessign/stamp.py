"""The visible signature: caption, layout and placement.

Layout (Serbian convention, name on its own line so it stays readable at
140 pt wide):

    Elektronski potpisao/la:
    <name from the certificate>
    Datum i vreme: YYYY-MM-DD HH:MM:SS
    Svrha / Razlog: <only when a reason is given>

The date is decorative: the signing time that counts is in the signature
dictionary, and with B-B it comes from this machine's clock.
"""

import re
from pathlib import Path

STAMP_SIZE = (140, 71)   # pt, taken from the reference corpus's stamps
STAMP_MARGIN = 36        # pt from the page edge for the default box


class StampError(Exception):
    pass


def display_name(cn: str) -> str:
    """The caption for a certificate CN: no MUP Sign/Auth suffix and no
    trailing ID number, so the page shows a name and not an identifier.
    The certificate itself is unaffected."""
    name = re.sub(r"\s+(Sign|Auth)\s*$", "", cn.strip(), flags=re.IGNORECASE)
    name = re.sub(r"(\s+\d+)+\s*$", "", name).strip()
    return name or cn


# ---- how the name is written ------------------------------------------
# The name always comes from the certificate; the person only picks how it
# is written. Script: a Cyrillic name may be shown in Latin (Serbian
# Cyrillic to Latin is exact). A Latin name is never turned into Cyrillic:
# without diacritics, or with lj/nj/dž, that goes wrong, and a Latin name
# usually means the person wants it in Latin. Case: as in the
# certificate, capitalised words, or all capitals.
SCRIPTS = ("original", "latin")
CASES = ("original", "title", "upper")

_CYR_TO_LAT = dict(zip(
    "абвгдђежзијклљмнњопрстћуфхцчџш",
    ["a", "b", "v", "g", "d", "đ", "e", "ž", "z", "i", "j", "k", "l", "lj", "m",
     "n", "nj", "o", "p", "r", "s", "t", "ć", "u", "f", "h", "c", "č", "dž", "š"]))


def is_cyrillic(name: str) -> bool:
    return any("Ѐ" <= ch <= "ӿ" for ch in name)


def to_latin(name: str) -> str:
    """Serbian Cyrillic to Latin. Љ Њ Џ become LJ NJ DŽ inside a word in
    capitals and Lj Nj Dž otherwise; anything that isn't Serbian Cyrillic
    is left alone."""
    out = []
    all_caps = not any(c.islower() for c in name)
    for i, ch in enumerate(name):
        lat = _CYR_TO_LAT.get(ch.lower())
        if lat is None:
            out.append(ch)
        elif not ch.isupper():
            out.append(lat)
        elif len(lat) == 1:
            out.append(lat.upper())
        else:
            nxt = name[i + 1] if i + 1 < len(name) else ""
            prev = name[i - 1] if i else ""
            caps = nxt.isupper() or (not nxt.isalpha() and (prev.isupper() or all_caps))
            out.append(lat.upper() if caps else lat.capitalize())
    return "".join(out)


def title_case(name: str) -> str:
    """Each part of the name with a capital first letter: words, and the
    halves of hyphenated or apostrophe names. "LJUBICA" gives "Ljubica"."""
    return re.sub(r"[^\W\d_]+", lambda m: m.group(0)[:1].upper() + m.group(0)[1:].lower(), name)


def styled_name(cn: str, script: str = "original", case: str = "original") -> str:
    """The stamp caption for a certificate CN, written as chosen. Unknown
    choices fall back to the certificate's own form."""
    name = display_name(cn)
    if script == "latin" and is_cyrillic(name):
        name = to_latin(name)
    if case == "title":
        name = title_case(name)
    elif case == "upper":
        name = name.upper()
    return name


def name_choices(cn: str) -> list[dict]:
    """The ways this name can be written, without repeats, the
    certificate's own form first. Latin is offered only for a Cyrillic name."""
    scripts = SCRIPTS if is_cyrillic(display_name(cn)) else ("original",)
    seen, out = set(), []
    for script in scripts:
        for case in CASES:
            text = styled_name(cn, script, case)
            if text not in seen:
                seen.add(text)
                out.append({"script": script, "case": case, "text": text})
    return out


def check_font(font: Path) -> None:
    if not font.is_file():
        raise StampError(f"no font file at {font}")
    from fontTools.ttLib import TTFont

    with TTFont(str(font), lazy=True) as tt:
        upem = tt["head"].unitsPerEm
    if upem != 1000:
        raise StampError(
            f"{font.name} has {upem} units per em; pyHanko 0.37 writes glyph widths "
            f"in font units, so only 1000-upem fonts draw correctly")


def stamp_style(font: Path, with_reason: bool):
    from pyhanko.pdf_utils.font.opentype import GlyphAccumulatorFactory
    from pyhanko.pdf_utils.text import TextBoxStyle
    from pyhanko.stamp import TextStampStyle

    lines = ["Elektronski potpisao/la:", "%(signer_name)s", "Datum i vreme: %(ts)s"]
    if with_reason:
        lines.append("Svrha / Razlog: %(reason)s")
    return TextStampStyle(
        stamp_text="\n".join(lines),
        timestamp_format="%Y-%m-%d %H:%M:%S",
        # Leading 1.3x: accented capitals (Ž Š Ć Đ) otherwise touch the
        # descenders of the line above.
        text_box_style=TextBoxStyle(
            font=GlyphAccumulatorFactory(str(font)), font_size=10, leading=13,
        ),
        border_width=1,
    )


def place(pdf: Path, page: int | None, box: tuple | None) -> tuple[int, tuple]:
    """(0-based page index, box in pt) for one file.

    `page` is 1-based, as people count pages; None means the last page.
    The default box sits bottom right of the page's visible area (CropBox).
    Raises StampError when the request does not fit the file.
    """
    from pypdf import PdfReader

    try:
        pages = PdfReader(str(pdf)).pages
        count = len(pages)
    except Exception as e:
        raise StampError(f"cannot read the pages of {pdf.name}: {type(e).__name__}: {e}")
    if page is None:
        index = count - 1
    elif 1 <= page <= count:
        index = page - 1
    else:
        raise StampError(f"{pdf.name}: page {page} is outside 1..{count}")
    rotation = 0
    try:
        rotation = int(pages[index].rotation) % 360
    except Exception:
        pass
    if rotation:
        # pyHanko draws the appearance in unrotated page space, so the
        # stamp would come out sideways for anyone viewing the page.
        raise StampError(f"{pdf.name}: page {index + 1} is rotated {rotation}°; a visible "
                         "stamp on a rotated page is not supported yet")
    crop = pages[index].cropbox
    left, bottom = float(crop.left), float(crop.bottom)
    right, top = float(crop.right), float(crop.top)
    if box is None:
        w, h = STAMP_SIZE
        x2, y1 = right - STAMP_MARGIN, bottom + STAMP_MARGIN
        box = (x2 - w, y1, x2, y1 + h)
    x1, y1, x2, y2 = box
    if not (left <= x1 < x2 <= right and bottom <= y1 < y2 <= top):
        raise StampError(f"{pdf.name}: box {tuple(box)} is not inside page {index + 1} "
                         f"({left:g},{bottom:g} .. {right:g},{top:g})")
    return index, tuple(round(float(v), 2) for v in box)


def parse_box(value: str) -> tuple:
    try:
        box = tuple(float(v) for v in value.split(","))
    except ValueError:
        box = ()
    if len(box) != 4 or not (box[0] < box[2] and box[1] < box[3]):
        raise ValueError(f"expected x1,y1,x2,y2 in pt with x1<x2 and y1<y2, got {value!r}")
    return box
