"""
SentinelX Integration Host — single uvicorn process on port 8000.

Mounts:
  - Vishnu's DLP module   → /dlp/...          (read-only import, unchanged)
  - Member 4's UEBA module → /api/ueba/...

The DLP module lives in vishnu/backend/modules/dlp but Member 4 also has
a modules/ package, so they cannot both live on sys.path at once.
Solution (zero changes to vishnu/): use importlib.util to load Vishnu's
modules under a private namespace (sentinelx_vishnu.*) while keeping the
route paths exactly as Vishnu defined them.

Start:
    uvicorn integration.main:app --host 0.0.0.0 --port 8000 --reload
  or use run_server.sh / run_server.ps1
"""

from __future__ import annotations

import importlib
import importlib.util
import logging
import os
import sys
import types

# ---------------------------------------------------------------------------
# Path configuration
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_HERE)

VISHNU_BACKEND = os.path.join(_REPO_ROOT, "Vishnu", "corporate-espionage", "backend")
MEMBER4_BACKEND = os.path.join(_REPO_ROOT, "Member 4", "backend")

# Member 4 goes on sys.path normally (its modules/ owns `modules.ueba`)
if MEMBER4_BACKEND not in sys.path:
    sys.path.insert(0, MEMBER4_BACKEND)

# ---------------------------------------------------------------------------
# DLP env setup — Vishnu's database.py reads env vars via dotenv
# ---------------------------------------------------------------------------
os.environ.setdefault("DB_USER", "sentinelx_user")
os.environ.setdefault("DB_PASSWORD", "sentinelx_pass")
os.environ.setdefault("DB_HOST", "localhost")
os.environ.setdefault("DB_PORT", "5432")
os.environ.setdefault("DB_NAME", "sentinelx_db")
os.environ.setdefault("DATABASE_URL",
    "postgresql://sentinelx_user:sentinelx_pass@localhost:5432/sentinelx_db")

# ---------------------------------------------------------------------------
# Load Vishnu's modules under a private namespace so they never clash with
# Member 4's modules/ package.  We register them as:
#   vishnu_db        ← vishnu/backend/database.py
#   vishnu_models    ← vishnu/backend/models.py
#   vishnu_schemas   ← vishnu/backend/schemas.py
#   vishnu_modules.dlp.classifier / .detector / .router
#   vishnu_modules.ueba.detector / .router   (Vishnu's stub UEBA)
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger(__name__)


def _load_vishnu_module(relative_path: str, alias: str):
    """
    Load a Python file from VISHNU_BACKEND as module `alias`.

    On Python <3.10 Vishnu's files use `dict | None` union syntax which
    requires PEP 604 (3.10+).  We inject `from __future__ import annotations`
    at compile time so the type hints are treated as strings, not evaluated.
    The logic of the code is completely unchanged.
    """
    full_path = os.path.join(VISHNU_BACKEND, relative_path)
    with open(full_path, "r", encoding="utf-8") as fh:
        source = fh.read()

    # Inject future-annotations at the top (after any module docstring/encoding comment)
    # so that `dict | None` is treated as a string annotation and not evaluated at runtime.
    future_line = "from __future__ import annotations\n"
    if future_line not in source:
        source = future_line + source

    mod = types.ModuleType(alias)
    mod.__file__ = full_path
    mod.__spec__ = None
    mod.__package__ = alias.rsplit(".", 1)[0] if "." in alias else alias
    sys.modules[alias] = mod
    code = compile(source, full_path, "exec")
    exec(code, mod.__dict__)   # noqa: S102
    return mod


def _ensure_package(alias: str):
    """Create a stub package in sys.modules if not already present."""
    if alias not in sys.modules:
        pkg = types.ModuleType(alias)
        pkg.__path__ = []   # type: ignore[attr-defined]
        pkg.__package__ = alias
        sys.modules[alias] = pkg


# --- Leaf files first (dependency order) ---
def _bootstrap_vishnu():
    # 1. vishnu/backend/database.py → loaded as `database` (Vishnu uses bare `from database import ...`)
    #    We only do this if `database` isn't already a real module.
    if "database" not in sys.modules:
        _load_vishnu_module("database.py", "database")
        logger.info("Loaded Vishnu database → sys.modules['database']")

    # 2. models.py → `models`
    if "models" not in sys.modules:
        _load_vishnu_module("models.py", "models")
        logger.info("Loaded Vishnu models → sys.modules['models']")

    # 3. schemas.py → `schemas`
    if "schemas" not in sys.modules:
        _load_vishnu_module("schemas.py", "schemas")
        logger.info("Loaded Vishnu schemas → sys.modules['schemas']")

    # 4. modules/ package stub — this shadows Member4's modules package for DLP only
    # We use a specially named package to avoid interfering with ueba
    # Strategy: load dlp sub-files directly under `modules.dlp.*` namespace
    # but patch them IN AFTER Member4's modules package is already loaded.
    # Member4's modules/__init__.py is already imported.  We just add sub-modules.
    _ensure_package("modules.dlp")

    _load_vishnu_module(os.path.join("modules", "dlp", "classifier.py"),
                        "modules.dlp.classifier")
    _load_vishnu_module(os.path.join("modules", "dlp", "detector.py"),
                        "modules.dlp.detector")
    _load_vishnu_module(os.path.join("modules", "dlp", "router.py"),
                        "modules.dlp.router")
    logger.info("Loaded Vishnu DLP sub-modules into modules.dlp.*")

    # 5. core/correlation.py (used by vishnu's main but not needed in router)
    _ensure_package("core")
    _load_vishnu_module(os.path.join("core", "correlation.py"), "core.correlation")

    # 6. Vishnu UEBA stub (router and detector — these are lightweight stubs)
    _ensure_package("modules.vishnu_ueba")


_bootstrap_vishnu()

# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialise UEBA tables and synthetic data, then initialise DLP tables."""
    # --- UEBA init (Member 4) ---
    try:
        from db import SessionLocal as UEBASession
        from modules.ueba.service import initialise as ueba_init
        db = UEBASession()
        try:
            ueba_init(db)
        finally:
            db.close()
        logger.info("UEBA initialised")
    except Exception as exc:
        logger.error("UEBA initialisation failed: %s", exc)

    # --- DLP / Vishnu table init ---
    try:
        import database as vishnu_db_mod
        import models as vishnu_models_mod
        vishnu_models_mod.Base.metadata.create_all(bind=vishnu_db_mod.engine)
        logger.info("DLP/Vishnu tables initialised (employees, file_events, security_alerts, risk_scores)")
    except Exception as exc:
        logger.error("DLP table creation failed: %s", exc)

    # --- Sentinel Communicator init ---
    try:
        # Ensure Member4 backend is importable (may already be on path)
        import sys, os as _os
        _m4 = _os.path.join(_os.path.dirname(_os.path.dirname(__file__)), "Member 4", "backend")
        if _m4 not in sys.path:
            sys.path.insert(0, _m4)
        from db import SessionLocal as CommSession
        from modules.communicator.db_init import init_communicator_tables
        from modules.communicator.seed import seed_demo_users
        db2 = CommSession()
        try:
            init_communicator_tables(db2)
            seed_demo_users(db2)
        finally:
            db2.close()
        logger.info("Sentinel Communicator initialised")
    except Exception as exc:
        import traceback
        logger.error("Communicator initialisation failed: %s\n%s", exc, traceback.format_exc())

    yield


app = FastAPI(
    title="SentinelX Security Platform",
    description=(
        "Unified API — DLP (Data Loss Prevention) + UEBA (Insider Threat Intelligence).\n\n"
        "**⚠ All data is synthetic.** This prototype does not monitor real employees."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# ---------------------------------------------------------------------------
# CORS
# ---------------------------------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Mount DLP router (Vishnu's code — imported AS-IS)
# ---------------------------------------------------------------------------
try:
    from modules.dlp.router import router as dlp_router
    app.include_router(dlp_router)
    logger.info("DLP router mounted at /dlp")
except Exception as exc:
    logger.error("Failed to mount DLP router: %s", exc)

# ---------------------------------------------------------------------------
# Mount UEBA router (Member 4)
# ---------------------------------------------------------------------------
try:
    from modules.ueba.router import router as ueba_router
    app.include_router(ueba_router)
    logger.info("UEBA router mounted at /api/ueba")
except Exception as exc:
    logger.error("Failed to mount UEBA router: %s", exc)

# ---------------------------------------------------------------------------
# Mount Sentinel Communicator router
# ---------------------------------------------------------------------------
try:
    from modules.communicator.router import router as comm_router
    app.include_router(comm_router)
    logger.info("Communicator router mounted at /api/comm")
except Exception as exc:
    logger.error("Failed to mount Communicator router: %s", exc)

# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------

@app.get("/api/health", tags=["Health"])
def health():
    """Combined health check: DB, DLP, UEBA, ML model."""
    result: dict = {"status": "ok", "modules": {}}

    # DB connectivity (shared — both modules use same DB)
    try:
        from db import engine as ueba_engine
        import sqlalchemy
        with ueba_engine.connect() as conn:
            conn.execute(sqlalchemy.text("SELECT 1"))
        result["db"] = "ok"
    except Exception as exc:
        result["db"] = f"error: {exc}"
        result["status"] = "degraded"

    # DLP — check security_alerts table
    try:
        import database as vdb
        import sqlalchemy
        with vdb.engine.connect() as conn:
            conn.execute(sqlalchemy.text("SELECT 1"))
        result["modules"]["dlp"] = "ok"
    except Exception as exc:
        result["modules"]["dlp"] = f"unreachable: {exc}"
        result["status"] = "degraded"

    # UEBA
    try:
        from modules.ueba.anomaly import load_model
        model = load_model()
        result["modules"]["ueba"] = "ok"
        result["ml_model_loaded"] = model is not None
    except Exception as exc:
        result["modules"]["ueba"] = f"error: {exc}"
        result["status"] = "degraded"

    return result


@app.get("/", tags=["Root"])
def root():
    return {
        "platform": "SentinelX",
        "modules": ["dlp", "ueba"],
        "dlp_routes": "/dlp/summary  /dlp/alerts  /dlp/explain/{id}  /dlp/analyze",
        "ueba_routes": "/api/ueba/...",
        "docs": "/docs",
        "notice": "Synthetic data only — prototype does not monitor real employees.",
    }
