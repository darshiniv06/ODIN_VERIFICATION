import os
from app.config import settings
from app.models.database import SessionLocal, engine
from app.models.finding import FindingModel
from fastapi.testclient import TestClient
from app.main import app

def run_diagnostics():
    print("=== CHECK 1 & 2: BACKEND & DATABASE CONFIG ===")
    print("Database URL:", settings.DATABASE_URL)
    abs_db_path = os.path.abspath("vuln_verifier.db")
    print("Absolute DB Path:", abs_db_path)
    print("DB File Exists:", os.path.exists(abs_db_path))

    db = SessionLocal()
    db_findings = db.query(FindingModel).order_by(FindingModel.id.asc()).all()
    print(f"\n=== CHECK 3: DATABASE LAYER (FindingModel Count = {len(db_findings)}) ===")
    for f in db_findings:
        print(f"  DB ID {f.id:<2} | finding_id: {f.finding_id:<6} | scanner: {f.scanner:<12} | type: {f.vulnerability_type:<14} | param: {f.parameter:<8} | title: {f.title:<32} | url: {f.url}")

    client = TestClient(app)
    res = client.get("/api/findings")
    print(f"\n=== CHECK 3: GET /api/findings LAYER (Status = {res.status_code}, Count = {len(res.json())}) ===")
    findings_json = res.json()
    for f in findings_json:
        fid = f.get("finding_id")
        scan = f.get("scanner")
        vtype = f.get("vulnerability_type")
        param = f.get("parameter", "")
        title = f.get("title")
        url = f.get("url")
        print(f"  ID: {fid:<6} | scanner: {scan:<12} | type: {vtype:<14} | param: {param:<8} | title: {title:<32} | url: {url}")

    print("\n=== CHECK 4, 5, 6, 7: INDIVIDUAL API ENDPOINT CHECKS ===")
    for fid in ["F-001", "F-004", "F-005", "F-007"]:
        r = client.get(f"/api/findings/{fid}")
        print(f"GET /api/findings/{fid} -> Status {r.status_code}")
        if r.status_code == 200:
            f_data = r.json().get("finding", {})
            print(f"   Scanner={f_data.get('scanner')}, Type={f_data.get('vulnerability_type')}, URL={f_data.get('url')}, Param={f_data.get('parameter')}")

if __name__ == "__main__":
    run_diagnostics()
