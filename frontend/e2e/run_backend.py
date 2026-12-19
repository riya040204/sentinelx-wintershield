"""Launch the isolated E2E backend on a new database."""

from __future__ import annotations

import os
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "backend"))

db_path = pathlib.Path(os.environ["SENTINELX_DB_PATH"]).resolve()
db_path.parent.mkdir(parents=True, exist_ok=True)
if db_path.exists():
    raise RuntimeError("E2E requires a fresh database")

import uvicorn  # noqa: E402

uvicorn.run("app.main:app", host="127.0.0.1", port=18000, access_log=False)
