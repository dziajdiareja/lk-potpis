"""The DMG's background (with the Serbian install steps) and Uputstvo.pdf.

Gatekeeper stops an app signed only ad hoc before any of its code runs, so
the instructions live where people look when that happens: on the DMG
window, and in a short PDF beside the app.
Run from the repository root:
    .venv/bin/python packaging/dmg_assets.py
Writes packaging/build/dmg/background.tiff (1x + 2x) and Uputstvo.pdf.
"""

import os
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QMarginsF, QPointF, QRectF, Qt
from PySide6.QtGui import (QColor, QFont, QGuiApplication, QImage, QPageLayout, QPageSize,
                           QPainter, QPainterPath, QPdfWriter, QPen, QTextDocument)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from qessign import __version__  # noqa: E402

OUT = Path(__file__).resolve().parent / "build" / "dmg"
W, H = 660, 440                     # the DMG window, in points
APP_POS, LINK_POS, PDF_POS = (165, 125), (495, 125), (580, 345)   # icon centres (create-dmg)
BLUE = QColor("#2f7fd1")
INK = QColor("#1d2733")
MUTED = QColor("#5b6675")

STEPS = [
    ("1", "Prevucite „QES potpisivanje“ na fasciklu Applications."),
    ("2", "Pokrenite je. Na upozorenje macOS-a kliknite Done (ne Move to Trash)."),
    ("3", "Otvorite System Settings → Privacy & Security i kliknite Open Anyway. "
          "Samo prvi put."),
]


def background(scale: int) -> QImage:
    img = QImage(W * scale, H * scale, QImage.Format_ARGB32)
    img.fill(QColor("#f6f8fb"))
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing)
    p.setRenderHint(QPainter.TextAntialiasing)
    p.scale(scale, scale)

    # arrow from the app to Applications
    pen = QPen(BLUE, 5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen)
    y = APP_POS[1]
    p.drawLine(QPointF(APP_POS[0] + 85, y), QPointF(LINK_POS[0] - 92, y))
    head = QPainterPath(QPointF(LINK_POS[0] - 106, y - 14))
    head.lineTo(QPointF(LINK_POS[0] - 90, y))
    head.lineTo(QPointF(LINK_POS[0] - 106, y + 14))
    p.drawPath(head)

    # the steps
    top = 226
    p.setPen(Qt.NoPen)
    title = QFont()
    title.setPointSizeF(13)
    title.setBold(True)
    body = QFont()
    body.setPointSizeF(11.5)
    for i, (num, text) in enumerate(STEPS):
        yy = top + i * 50
        p.setBrush(BLUE)
        p.drawEllipse(QRectF(36, yy, 24, 24))
        p.setPen(QColor("white"))
        p.setFont(title)
        p.drawText(QRectF(36, yy, 24, 24), Qt.AlignCenter, num)
        p.setPen(INK)
        p.setFont(body)
        p.drawText(QRectF(72, yy + 2, 420, 46), Qt.TextWordWrap, text)
        p.setPen(Qt.NoPen)
    small = QFont()
    small.setPointSizeF(10)
    p.setFont(small)
    p.setPen(MUTED)
    p.drawText(QRectF(36, H - 26, 400, 18), Qt.AlignLeft, f"QES potpisivanje {__version__}")
    p.end()
    return img


GUIDE = f"""
<h1>QES potpisivanje {__version__}</h1>
<p>Aplikacija za kvalifikovano elektronsko potpisivanje PDF fajlova ličnom kartom
(MUP). Više fajlova se potpisuje odjednom, uz jedan unos PIN-a.</p>

<h2>Instalacija</h2>
<ol>
<li>Otvorite DMG i prevucite <b>QES potpisivanje</b> na fasciklu <b>Applications</b>.</li>
<li>Pokrenite aplikaciju iz Applications. Prvi put macOS javlja da ne može da proveri
aplikaciju. Kliknite <b>Done</b> (ne <i>Move to Trash</i>).</li>
<li>Otvorite <b>System Settings → Privacy &amp; Security</b>, spustite se do poruke o
aplikaciji „QES potpisivanje“ i kliknite <b>Open Anyway</b>, pa potvrdite. To se radi
samo jednom na svakom računaru.</li>
</ol>
<p><i>Desni klik → Open više ne pomaže: od macOS 15 jedini put je Open Anyway u
podešavanjima.</i></p>

<h2>Potpisivanje</h2>
<ol>
<li>Ubacite ličnu kartu u čitač. Gore u prozoru, pod „Potpisujem kao“, pojavljuje se
kartica i vaš sertifikat. Ako je nema, kliknite <b>Osveži</b>.</li>
<li>Kliknite <b>+ Dodaj fajlove</b> ili prevucite PDF fajlove (ili ceo folder) u
prozor. Uz svaki fajl piše da li može da se potpiše.</li>
<li>Kliknite na stranu da postavite vidljivi potpis, ili prevucite pravougaonik.
Ako je uključeno „Ista pozicija potpisa za sve fajlove“, jedno postavljanje važi za
sve fajlove.</li>
<li>Kliknite <b>Potpiši</b>. Otvara se prozor sa pregledom: ime na potpisu, pozicija
i gde se čuvaju potpisani fajlovi. Unesite PIN i potvrdite.</li>
</ol>
<p>Potpisani fajl se čuva pored originala, sa nastavkom <b>_potpisan</b>
(npr. <i>ugovor_potpisan.pdf</i>). Original se nikad ne menja. Folder i nastavak
menjate u Podešavanjima (⌘,).</p>

<h2>PIN: važno</h2>
<ul>
<li>Posle <b>tri pogrešna PIN-a kartica se blokira</b>. Aplikacija zato nikad ne
pokušava ponovo sama: posle pogrešnog PIN-a proverite ga pre sledećeg pokušaja.</li>
<li>Kada kartica javi poslednji pokušaj, aplikacija to jasno kaže i pre slanja
traži dodatnu potvrdu.</li>
<li>PIN se unosi jednom: dok je aplikacija otvorena, sledeća potpisivanja ga ne
traže. PIN se nigde ne čuva.</li>
</ul>

<h2>Kada nešto ne radi</h2>
<ul>
<li><b>Kartica nije pronađena:</b> proverite da je čitač priključen i kartica
ubačena, pa kliknite Osveži.</li>
<li><b>Kartica izvađena tokom potpisivanja:</b> već potpisani fajlovi su ispravni,
ostali nisu dirani. Vratite karticu, kliknite Osveži i potpišite preostale.</li>
<li><b>Fajl je zaključan ili šifrovan:</b> aplikacija to kaže pre potpisivanja i
objašnjava zašto, pa takav fajl preskače.</li>
</ul>
"""


def guide_pdf(path: Path):
    writer = QPdfWriter(str(path))
    writer.setPageSize(QPageSize(QPageSize.A4))
    writer.setPageMargins(QMarginsF(18, 16, 18, 16), QPageLayout.Millimeter)
    writer.setResolution(300)
    writer.setTitle("QES potpisivanje: uputstvo")
    doc = QTextDocument()
    doc.documentLayout().setPaintDevice(writer)   # points as the PDF's points, not the screen's
    doc.setDocumentMargin(0)                      # the page margins already frame it
    doc.setDefaultStyleSheet(
        "h1 { color: #174a86; font-size: 20pt; } h2 { color: #174a86; font-size: 14pt; "
        "margin-top: 14px; } p, li { font-size: 11pt; line-height: 140%; }")
    font = QFont()
    font.setPointSizeF(11)
    doc.setDefaultFont(font)
    doc.setHtml(GUIDE)
    rect = writer.pageLayout().paintRectPixels(writer.resolution())
    doc.setTextWidth(rect.width())
    if doc.size().height() > rect.height():
        raise SystemExit(f"Uputstvo no longer fits on one page: {doc.size().height():.0f} > {rect.height():.0f}")
    painter = QPainter(writer)           # one page, drawn directly: no blank trailing page
    doc.drawContents(painter)
    painter.end()


def main():
    app = QGuiApplication(sys.argv[:1])
    OUT.mkdir(parents=True, exist_ok=True)
    one, two = OUT / "background.png", OUT / "background@2x.png"
    background(1).save(str(one))
    background(2).save(str(two))
    subprocess.run(["tiffutil", "-cathidpicheck", str(one), str(two), "-out",
                    str(OUT / "background.tiff")], check=True, capture_output=True)
    guide_pdf(OUT / "Uputstvo.pdf")
    print(OUT)
    del app


if __name__ == "__main__":
    main()
