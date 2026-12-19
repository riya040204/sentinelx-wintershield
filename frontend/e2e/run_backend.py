"""Launch the isolated E2E backend after clearing only its dedicated database.

Playwright starts webServer processes before globalSetup, so database cleanup
must happen here to avoid deleting a freshly initialized schema.
"""

from __future__ import annotations

import os
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "backend"))

db_path = pathlib.Path(os.environ["SENTINELX_DB_PATH"]).resolve()
db_path.parent.mkdir(parents=True, exist_ok=True)
for suffix in ("", "-wal", "-shm"):
    target = db_path.with_name(db_path.name + suffix)
    if target.exists():
        target.unlink()

import uvicorn  # noqa: E402

uvicorn.run("app.main:app", host="127.0.0.1", port=8000, access_log=False)
