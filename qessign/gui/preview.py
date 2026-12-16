"""Page preview with drag-to-place stamp box.

- The page is rendered with pypdfium2 at the widget's size (and the
  screen's pixel ratio, so it stays sharp on Retina displays).
- Drag on the page draws a box (QRubberBand). A plain click places a box
  of the default 140 x 71 pt centred on the click. Dragging inside an
  existing box moves it.
- Every box is converted to PDF points through geometry.PageGeometry (Y
  flip, crop box) and reported with boxChanged; the widget never holds a
  pixel rectangle as the truth.
"""

import pypdfium2 as pdfium
from PySide6.QtCore import QPoint, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QImage, QPainter, QPen
from PySide6.QtWidgets import QRubberBand, QSizePolicy, QWidget

from .. import stamp
from .geometry import PageGeometry

MIN_BOX = (50.0, 25.0)      # pt; smaller is unreadable, so it becomes the default size
MARGIN = 12                 # px around the page


class PageView(QWidget):
    boxChanged = Signal(object)          # (x1, y1, x2, y2) in PDF points, or None

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.setMinimumSize(320, 360)
        self.setMouseTracking(True)
        self._doc = None
        self._doc_path = None
        self._index = 0
        self._image: QImage | None = None
        self._geo: PageGeometry | None = None
        self._origin = QPoint(0, 0)       # where the page image starts in the widget
        self._box = None                  # PDF points
        self._placeable = False
        self._reason = ""                 # why placement is off (shown on the page)
        self._caption = ["Elektronski potpisao/la:", "Ime i prezime",
                         "Datum i vreme: 2026-01-01 12:00:00"]
        self._band = QRubberBand(QRubberBand.Rectangle, self)
        self._press: QPoint | None = None
        self._move_offset: QPoint | None = None
        self._render_timer = QTimer(self, singleShot=True, interval=80)
        self._render_timer.timeout.connect(self._render)

    # ---- document ------------------------------------------------------
    def clear(self, message: str = ""):
        self._close_doc()
        self._image, self._geo, self._box = None, None, None
        self._reason = message
        self.update()

    def _close_doc(self):
        if self._doc is not None:
            try:
                self._doc.close()
            except Exception:
                pass
        self._doc, self._doc_path = None, None

    def show_page(self, path, index: int) -> tuple[int, int]:
        """Show page `index` (0-based) of `path`; returns (page_count, rotation)."""
        if str(path) != self._doc_path:
            self._close_doc()
            self._doc = pdfium.PdfDocument(str(path))
            try:
                self._doc.init_forms()        # draw form fields and signature stamps
            except Exception:
                pass
            self._doc_path = str(path)
        count = len(self._doc)
        self._index = max(0, min(index, count - 1))
        rotation = self._doc[self._index].get_rotation() % 360
        self._render()
        return count, rotation

    def set_box(self, box):
        self._box = tuple(box) if box else None
        self.update()

    def box(self):
        return self._box

    def set_placeable(self, on: bool, reason: str = ""):
        self._placeable, self._reason = on, ("" if on else reason)
        self.setCursor(Qt.CrossCursor if on else Qt.ArrowCursor)
        self.update()

    def set_caption(self, lines):
        self._caption = list(lines)
        self.update()

    # ---- rendering -----------------------------------------------------
    def _render(self):
        if self._doc is None:
            return
        page = self._doc[self._index]
        left, bottom, right, top = page.get_cropbox()
        avail_w = max(self.width() - 2 * MARGIN, 50)
        avail_h = max(self.height() - 2 * MARGIN, 50)
        scale = min(avail_w / (right - left), avail_h / (top - bottom))
        dpr = self.devicePixelRatioF()
        bitmap = page.render(scale=scale * dpr, may_draw_forms=True)
        fmt = {3: QImage.Format_BGR888, 4: QImage.Format_ARGB32}.get(bitmap.n_channels,
                                                                    QImage.Format_BGR888)
        image = QImage(bytes(bitmap.buffer), bitmap.width, bitmap.height, bitmap.stride, fmt).copy()
        image.setDevicePixelRatio(dpr)
        self._image = image
        self._geo = PageGeometry(left, bottom, right, top, scale)
        self._origin = QPoint((self.width() - self._geo.width_px) // 2,
                              (self.height() - self._geo.height_px) // 2)
        self.update()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self._doc is not None:
            self._render_timer.start()

    def sizeHint(self):
        return QSize(560, 720)

    # ---- painting ------------------------------------------------------
    def _box_rect(self) -> QRect | None:
        if not (self._box and self._geo):
            return None
        x, y, w, h = self._geo.box_to_rect(self._box)
        return QRect(round(x) + self._origin.x(), round(y) + self._origin.y(), round(w), round(h))

    def paintEvent(self, event):
        p = QPainter(self)
        p.fillRect(self.rect(), self.palette().window())
        if self._image is not None:
            p.fillRect(QRect(self._origin + QPoint(3, 3),
                             QSize(self._geo.width_px, self._geo.height_px)), QColor(0, 0, 0, 40))
            p.drawImage(self._origin, self._image)
        rect = self._box_rect()
        if rect is not None:
            p.fillRect(rect, QColor(40, 110, 220, 40))
            p.setPen(QPen(QColor(40, 110, 220), 1.5))
            p.drawRect(rect)
            self._draw_caption(p, rect.adjusted(4, 3, -4, -3))
        if self._reason:
            p.setPen(self.palette().text().color())
            box = self.rect().adjusted(30, 0, -30, 0)
            if self._image is not None:
                box = QRect(self._origin, QSize(self._geo.width_px, 60)).adjusted(8, 8, -8, 0)
                p.fillRect(box, QColor(255, 248, 220, 235))
                p.setPen(QColor(120, 70, 0))
            p.drawText(box, Qt.AlignCenter | Qt.TextWordWrap, self._reason)
        p.end()

    def _draw_caption(self, p: QPainter, rect: QRect):
        """An approximation of the stamp, scaled to the box like pyHanko does."""
        if rect.width() < 20 or rect.height() < 12:
            return
        font = QFont(self.font())
        size = 10 * (self._geo.scale if self._geo else 1)
        lines = self._caption
        while size > 3:
            font.setPixelSize(max(int(size), 3))
            fm = QFontMetrics(font)
            if (max(fm.horizontalAdvance(t) for t in lines) <= rect.width()
                    and fm.lineSpacing() * 1.3 * len(lines) <= rect.height() + fm.lineSpacing() * 0.3):
                break
            size -= 0.5
        p.setFont(font)
        p.setPen(QColor(20, 20, 20))
        fm = QFontMetrics(font)
        step = fm.lineSpacing() * 1.3
        y = rect.top() + (rect.height() - step * len(lines)) / 2 + fm.ascent()
        for t in lines:
            p.drawText(QPoint(rect.left(), round(y)), t)
            y += step

    # ---- mouse ---------------------------------------------------------
    def _on_page(self, pos: QPoint) -> bool:
        return (self._geo is not None
                and QRect(self._origin, QSize(self._geo.width_px, self._geo.height_px)).contains(pos))

    def _local(self, pos: QPoint):
        return pos.x() - self._origin.x(), pos.y() - self._origin.y()

    def mousePressEvent(self, e):
        if not self._placeable or e.button() != Qt.LeftButton or not self._on_page(e.position().toPoint()):
            return
        pos = e.position().toPoint()
        rect = self._box_rect()
        if rect is not None and rect.contains(pos):
            self._move_offset = pos - rect.topLeft()
            return
        self._press = pos
        self._band.setGeometry(QRect(pos, QSize()))
        self._band.show()

    def mouseMoveEvent(self, e):
        pos = e.position().toPoint()
        if self._move_offset is not None and self._box and self._geo:
            w = self._box[2] - self._box[0]
            h = self._box[3] - self._box[1]
            x, y = self._local(pos - self._move_offset)
            X, Y = self._geo.to_pdf(x, y)            # top-left corner in PDF points
            g = self._geo
            X = min(max(X, g.left), g.right - w)
            Y = min(max(Y, g.bottom + h), g.top)
            self._box = tuple(round(v, 2) for v in (X, Y - h, X + w, Y))
            self.update()
        elif self._press is not None:
            self._band.setGeometry(QRect(self._press, pos).normalized())
        elif self._placeable:
            rect = self._box_rect()
            self.setCursor(Qt.SizeAllCursor if rect is not None and rect.contains(pos)
                           else Qt.CrossCursor)

    def mouseReleaseEvent(self, e):
        if e.button() != Qt.LeftButton:
            return
        if self._move_offset is not None:
            self._move_offset = None
            self.boxChanged.emit(self._box)
            return
        if self._press is None:
            return
        self._band.hide()
        start, end = self._press, e.position().toPoint()
        self._press = None
        g = self._geo
        (x1, y1), (x2, y2) = self._local(start), self._local(end)
        box = g.rect_to_box(x1, y1, x2, y2)
        if box[2] - box[0] < MIN_BOX[0] or box[3] - box[1] < MIN_BOX[1]:
            cx, cy = (x1 + x2) / 2, (y1 + y2) / 2
            box = g.box_at(cx, cy, stamp.STAMP_SIZE)
        self._box = box
        self.update()
        self.boxChanged.emit(box)

    # for tests and keyboard users
    def place_at_pdf(self, box):
        self._box = tuple(box)
        self.update()
        self.boxChanged.emit(self._box)

    def geometry_info(self) -> PageGeometry | None:
        return self._geo

    def page_origin(self) -> QPoint:
        return QPoint(self._origin)
