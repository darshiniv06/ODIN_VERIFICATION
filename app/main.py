from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from contextlib import asynccontextmanager
import os

from app.models.database import engine, Base, SessionLocal, get_db, run_lightweight_migrations
from app.models.database_seeder import seed_database
from app.api import routes_findings, routes_verification, routes_results, routes_targets, routes_privacy
from app.config import settings
from app.harness.tool_manager import ToolManager

# Initialize Database tables
Base.metadata.create_all(bind=engine)
# Patch any pre-existing DB (e.g. a checked-in verifier.db from an older
# schema) with columns added since it was created, without requiring a
# manual DROP/recreate.
run_lightweight_migrations()

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Lifecycle Startup: Start bundled SQLMap REST API
    manager = ToolManager()
    manager.start_sqlmap_api()
    yield
    # Lifecycle Shutdown: Terminate SQLMap process cleanly
    manager.stop_sqlmap_api()

app = FastAPI(
    title="Odin — AI-Assisted Vulnerability Verification and False-Positive Reduction System",
    description="Prototype for automated security vulnerability verification and evidence collection.",
    version="1.0.0",
    lifespan=lifespan
)

# Enable CORS for development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount API routers
app.include_router(routes_findings.router, prefix="/api")
app.include_router(routes_verification.router, prefix="/api")
app.include_router(routes_results.router, prefix="/api")
app.include_router(routes_targets.router, prefix="/api")
app.include_router(routes_privacy.router, prefix="/api")

@app.get("/api/health")
def get_health_status(db: Session = Depends(get_db)):
    # 1. DB check
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception:
        try:
            from sqlalchemy import select
            db.scalar(select(1))
            db_status = "connected"
        except Exception:
            db_status = "error"

    # 2. Check SQLMap API status
    manager = ToolManager()
    sqlmap_status = manager.get_sqlmap_status()
    if not settings.is_sqlmap_available():
        sqlmap_status = "ERROR (Source Missing)"

    # 3. Check Dalfox CLI status
    dalfox_status = "Connected" if settings.is_dalfox_available() else "ERROR (Executable Missing)"

    # 4. Check Wapiti CLI status (CSRF falls back to a direct token-probe
    # technique when Wapiti isn't installed, so this is informational, not
    # a hard failure -- see csrf_verifier.py).
    wapiti_status = "Connected" if settings.is_wapiti_available() else "Not Installed (direct-probe fallback active)"

    # 5. Loxs: native Python + requests, no external binary -- "available"
    # whenever the feature flag is on. Selenium/Chromium (for XSS
    # corroboration + PoC screenshots) is checked separately since it's an
    # optional capability within Loxs, not a hard requirement for it.
    loxs_selenium_available = False
    try:
        from app.adapters.loxs_adapter import LoxsAdapter
        loxs_selenium_available = LoxsAdapter.is_selenium_available()
    except Exception:
        loxs_selenium_available = False
    loxs_status = "Connected" if getattr(settings, "LOXS_ENABLED", True) else "Disabled"

    return {
        "status": "healthy",
        "database": db_status,
        # Bump this string every time a fix lands in a verifier/hub file.
        # Purely diagnostic -- exists because "I applied a code fix but the
        # running server still shows the old broken behavior" is
        # indistinguishable from "the fix didn't work" without some way to
        # confirm which code the LIVE process actually has loaded. Editing
        # files (or extracting a new zip) does NOT hot-reload a running
        # uvicorn/Docker process by itself -- check this value against the
        # changelog in PROJECT_STATUS.md after a rebuild+restart if a fix
        # doesn't seem to be taking effect.
        "build_marker": "round18-dalfox-header-csv-and-sqli-tainted-param",
        "integrations": {
            "sqlmap_api": sqlmap_status,
            "dalfox": dalfox_status,
            "wapiti": wapiti_status,
            "loxs": loxs_status,
            "loxs_selenium": "Connected" if loxs_selenium_available else "Not Installed (corroboration/screenshots skipped)",
            "csrf_verifier": "Available"
        }
    }

# Helper to support DB text query checks in health route
from sqlalchemy import text

# Ensure the static files directory exists before mounting
static_dir = os.path.join(os.path.dirname(__file__), "static")
if not os.path.exists(static_dir):
    os.makedirs(static_dir)

# Mount static frontend files
app.mount("/", StaticFiles(directory=static_dir, html=True), name="static")
