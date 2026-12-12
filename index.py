"""Vercel entrypoint.

Vercel looks for a WSGI ``app`` in ``index.py`` at the project root. The
application itself lives in ``app/`` (and also runs locally through ``run.py``),
so this file only puts the root on the import path and builds the app.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402

app = create_app()
