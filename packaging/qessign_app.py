"""Entry point of the macOS app (PyInstaller).

The same binary is the window and, started with --qessign-worker, the
signing worker process the window talks to. The worker never loads Qt,
so it shows no Dock icon.
"""

import sys

from qessign import resources

if len(sys.argv) > 1 and sys.argv[1] == resources.WORKER_FLAG:
    from qessign.worker import main as worker_main

    del sys.argv[1]
    worker_main()
else:
    from qessign.gui.app import main as gui_main

    gui_main([sys.argv[0]])
