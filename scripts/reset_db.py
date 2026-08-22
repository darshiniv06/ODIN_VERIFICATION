import sys
from pathlib import Path

# Setup sys.path to resolve project modules
sys.path.append(str(Path(__file__).resolve().parent.parent))

from app.models.database import SessionLocal, Base, engine
from sqlalchemy import text

def main():
    print("[*] Cleaning up SQLite database records...")
    db = SessionLocal()
    try:
        # Recreate tables if missing
        Base.metadata.create_all(bind=engine)
        
        # Truncate tables cleanly
        db.execute(text("DELETE FROM verification_results"))
        db.execute(text("DELETE FROM verification_requests"))
        db.execute(text("DELETE FROM execution_logs"))
        db.execute(text("DELETE FROM findings"))
        db.commit()
        print("[OK] Database tables cleared. Fresh state ready.")
    except Exception as e:
        db.rollback()
        print(f"[ERROR] Failed to clear database tables: {e}")
    finally:
        db.close()

if __name__ == "__main__":
    main()
