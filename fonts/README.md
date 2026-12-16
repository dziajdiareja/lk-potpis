# Fonts

- `DejaVuSans.ttf`: DejaVu Sans 2.35, unmodified.
- `DejaVuSans-upem1000.ttf`: the same font rescaled from 2048 to 1000 units
  per em, because pyHanko 0.37 writes glyph widths in raw font units (see
  `qessign/resources.py`). Only the scale changed; the font keeps the name
  "DejaVu Sans", which the licence allows (a modified font must not be named
  "Bitstream", "Vera", "Tavmjong Bah" or "Arev").

Licence: `LICENSE-DejaVu.txt` (Bitstream Vera and Arev licences; DejaVu's
own changes are public domain). It ships in the app next to the font.
