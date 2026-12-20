import os
import sys

# Ensure `backend/` is on sys.path so `from app...` imports work regardless of
# where pytest is invoked from (repo root or backend/).
BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

# Also ensure repo root is on sys.path for `from backend.agents...` imports.
REPO_ROOT = os.path.abspath(os.path.join(BACKEND_DIR, ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
