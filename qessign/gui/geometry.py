"""Screen <-> PDF coordinates for the page preview. No Qt, so it is tested
on its own.

The two traps: image Y grows downwards while PDF Y grows
upwards, and PDF boxes are relative to the page's origin, not the crop
box's corner. Rotated pages are not converted: pyHanko would draw the stamp
sideways on them, so placement refuses them (see stamp.place).
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class PageGeometry:
    left: float      # crop box, PDF points
    bottom: float
    right: float
    top: float
    scale: float     # image pixels per PDF point

    @property
    def width_px(self) -> int:
        return round((self.right - self.left) * self.scale)

    @property
    def height_px(self) -> int:
        return round((self.top - self.bottom) * self.scale)

    def to_pdf(self, x: float, y: float) -> tuple[float, float]:
        """Image pixel -> PDF point."""
        return self.left + x / self.scale, self.top - y / self.scale

    def to_image(self, X: float, Y: float) -> tuple[float, float]:
        """PDF point -> image pixel."""
        return (X - self.left) * self.scale, (self.top - Y) * self.scale

    def rect_to_box(self, x1, y1, x2, y2) -> tuple[float, float, float, float]:
        """Image rectangle (any two corners) -> PDF box (x1, y1, x2, y2),
        bottom-left first, clamped to the crop box, rounded to 0.01 pt."""
        (ax, ay), (bx, by) = self.to_pdf(x1, y1), self.to_pdf(x2, y2)
        lo_x, hi_x = sorted((ax, bx))
        lo_y, hi_y = sorted((ay, by))
        lo_x, hi_x = max(lo_x, self.left), min(hi_x, self.right)
        lo_y, hi_y = max(lo_y, self.bottom), min(hi_y, self.top)
        return tuple(round(v, 2) for v in (lo_x, lo_y, hi_x, hi_y))

    def box_to_rect(self, box) -> tuple[float, float, float, float]:
        """PDF box -> image rectangle (left, top, width, height)."""
        x1, y1, x2, y2 = box
        left, top = self.to_image(x1, y2)
        return left, top, (x2 - x1) * self.scale, (y2 - y1) * self.scale

    def box_at(self, x: float, y: float, size: tuple[float, float]) -> tuple:
        """A box of `size` points centred on an image point, kept inside the page."""
        cx, cy = self.to_pdf(x, y)
        w, h = size
        x1 = min(max(cx - w / 2, self.left), self.right - w)
        y1 = min(max(cy - h / 2, self.bottom), self.top - h)
        return tuple(round(v, 2) for v in (x1, y1, x1 + w, y1 + h))
