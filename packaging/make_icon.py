"""Draws the app icon and writes packaging/build/QESsign.icns (needs iconutil).

A white page with a blue signature stroke on the app's accent blue, inside
the macOS icon grid (824 of 1024 px, rounded). Run from the repository root:
    .venv/bin/python packaging/make_icon.py
"""

import os
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QGuiApplication, QImage, QPainter, QPainterPath, QPen

OUT = Path(__file__).resolve().parent / "build"
BLUE = QColor("#2f7fd1")
DEEP = QColor("#174a86")


def draw(size: int) -> QImage:
    img = QImage(size, size, QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(size / 1024, size / 1024)
    # body: the macOS grid, 824 px with 100 px margins and a ~185 px radius
    p.setPen(Qt.NoPen)
    p.setBrush(BLUE)
    p.drawRoundedRect(QRectF(100, 100, 824, 824), 185, 185)
    # the page, with a folded corner
    page = QPainterPath()
    page.moveTo(300, 210)
    page.lineTo(640, 210)
    page.lineTo(740, 310)
    page.lineTo(740, 814)
    page.lineTo(300, 814)
    page.closeSubpath()
    p.setBrush(QColor("white"))
    p.drawPath(page)
    fold = QPainterPath()
    fold.moveTo(640, 210)
    fold.lineTo(640, 310)
    fold.lineTo(740, 310)
    fold.closeSubpath()
    p.setBrush(QColor("#cfe0f4"))
    p.drawPath(fold)
    # text lines
    p.setBrush(QColor("#c4d3e6"))
    for y, w in ((330, 270), (390, 360), (450, 330), (510, 360)):
        p.drawRoundedRect(QRectF(350, y, w, 26), 13, 13)
    # the signature
    pen = QPen(DEEP, 30, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    sig = QPainterPath(QPointF(360, 700))
    sig.cubicTo(QPointF(400, 600), QPointF(450, 600), QPointF(440, 690))
    sig.cubicTo(QPointF(430, 760), QPointF(500, 740), QPointF(540, 660))
    sig.cubicTo(QPointF(570, 610), QPointF(600, 640), QPointF(590, 700))
    sig.cubicTo(QPointF(585, 735), QPointF(640, 720), QPointF(690, 680))
    p.drawPath(sig)
    p.setPen(QPen(DEEP, 12, Qt.SolidLine, Qt.RoundCap))
    p.drawLine(QPointF(350, 760), QPointF(690, 760))
    p.end()
    return img


def main():
    app = QGuiApplication(sys.argv[:1])
    iconset = OUT / "QESsign.iconset"
    iconset.mkdir(parents=True, exist_ok=True)
    for base in (16, 32, 128, 256, 512):
        draw(base).save(str(iconset / f"icon_{base}x{base}.png"))
        draw(base * 2).save(str(iconset / f"icon_{base}x{base}@2x.png"))
    draw(1024).save(str(OUT / "icon_1024.png"))
    subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(OUT / "QESsign.icns")], check=True)
    print(OUT / "QESsign.icns")
    del app


if __name__ == "__main__":
    main()
