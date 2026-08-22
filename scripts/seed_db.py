import sys
from pathlib import Path

# Setup sys.path to resolve project modules
sys.path.append(str(Path(__file__).resolve().parent.parent))

from app.models.database import SessionLocal, engine, Base
from app.models.database_seeder import seed_database

def main():
    print("[*] Recreating database tables...")
    Base.metadata.create_all(bind=engine)
    
    db = SessionLocal()
    try:
        seed_database(db)
    except Exception as e:
        print(f"[ERROR] Failed to seed database: {e}")
    finally:
        db.close()

if __name__ == "__main__":
    main()
