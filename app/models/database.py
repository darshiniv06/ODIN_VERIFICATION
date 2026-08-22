import logging
from sqlalchemy import create_engine, text, inspect
from sqlalchemy.orm import declarative_base, sessionmaker
from app.config import settings

logger = logging.getLogger(__name__)

# For SQLite, we add connect_args={"check_same_thread": False}
connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    connect_args["check_same_thread"] = False

engine = create_engine(settings.DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def run_lightweight_migrations():
    """
    Base.metadata.create_all() only creates missing *tables*; it never adds
    columns to a table that already exists (e.g. an existing verifier.db
    checked in / left over from before needs_review/discrepancy/raw_tool_log
    were added to VerificationResultModel). This adds any missing columns
    in-place so upgrading doesn't require deleting the database. SQLite-only
    (ADD COLUMN is safe/cheap there); other backends should use a real
    migration tool such as Alembic in that case, so this is a no-op for them.
    """
    if not settings.DATABASE_URL.startswith("sqlite"):
        return

    inspector = inspect(engine)
    tables = inspector.get_table_names()

    per_table_missing_cols = {}
    if "verification_results" in tables:
        per_table_missing_cols["verification_results"] = {
            "raw_tool_log": "TEXT",
            "needs_review": "BOOLEAN DEFAULT 0 NOT NULL",
            "discrepancy": "JSON",
        }
    if "targets" in tables:
        per_table_missing_cols["targets"] = {
            "scan_mode": "VARCHAR DEFAULT 'SAFE' NOT NULL",
            "custom_scan_profile": "JSON",
        }

    with engine.begin() as conn:
        for table_name, missing_col_ddl in per_table_missing_cols.items():
            existing_cols = {c["name"] for c in inspector.get_columns(table_name)}
            for col_name, ddl_type in missing_col_ddl.items():
                if col_name not in existing_cols:
                    logger.info(f"[migration] Adding missing column {table_name}.{col_name}")
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {ddl_type}"))
