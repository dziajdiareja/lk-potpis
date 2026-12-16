"""Desktop app (milestone M3): PySide6 front end over the same signing core
as the command line. Run with: python -m qessign.gui

  app       QApplication set-up and entry point
  window    the main window
  preview   page rendering (pypdfium2) and drag-to-place stamp box
  tasks     background work: device scan, preflight queue, signing session
  geometry  screen <-> PDF coordinates (Y flip, crop box), no Qt
  text      Serbian Latin UI strings and plurals, no Qt
"""
