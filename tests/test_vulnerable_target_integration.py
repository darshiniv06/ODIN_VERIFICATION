import pytest
import json
from fastapi.testclient import TestClient
from app.main import app
from app.models.database import SessionLocal, Base, engine
from sqlalchemy import text

client = TestClient(app)

@pytest.fixture
def clean_db():
    """Wipes and recreates database tables for isolated testing."""
    db = SessionLocal()
    try:
        db.execute(text("DELETE FROM verification_results"))
        db.execute(text("DELETE FROM verification_requests"))
        db.execute(text("DELETE FROM execution_logs"))
        db.execute(text("DELETE FROM findings"))
        db.commit()
    except Exception:
        db.rollback()
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)
    finally:
        db.close()
    yield

def test_vulnerable_sqli_true_positive(clean_db):
    # Real vulnerable SQL Injection (GET /product?id=10) -> TRUE_POSITIVE
    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:5000",
                "alerts": [
                    {
                        "alert": "SQL Injection alert",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:5000/product?id=10",
                                "method": "GET",
                                "param": "id",
                                "evidence": "error in SQL syntax"
                            }
                        ]
                    }
                ]
            }
        ]
    }

    # Upload finding
    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_export.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res.status_code == 200
    finding_id = upload_res.json()["ids"][0]
    assert finding_id == "F-001"

    # Verify finding
    verify_res = client.post(f"/api/verification/verify/{finding_id}")
    assert verify_res.status_code == 200
    res_data = verify_res.json()
    
    assert res_data["status"] == "TRUE_POSITIVE"
    assert res_data["tool_used"] == "SQLMap"
    assert res_data["evidence"]["execution_status"] == "SUCCESS"
    assert res_data["evidence"]["target_reachable"] is True
    assert res_data["evidence"]["verification_completed"] is True
    assert res_data["evidence"]["vulnerability_detected"] is True
    assert len(res_data["evidence"]["evidence"]) > 0

def test_safe_endpoint_false_positive(clean_db):
    # Non-vulnerable endpoint (GET /safe-search?q=test) -> FALSE_POSITIVE
    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:5000",
                "alerts": [
                    {
                        "alert": "SQL Injection alert",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:5000/safe-search?q=test",
                                "method": "GET",
                                "param": "q",
                                "evidence": "error in SQL syntax"
                            }
                        ]
                    }
                ]
            }
        ]
    }

    # Upload finding
    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_export.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res.status_code == 200
    finding_id = upload_res.json()["ids"][0]

    # Verify finding
    verify_res = client.post(f"/api/verification/verify/{finding_id}?mode=FULL")
    assert verify_res.status_code == 200
    res_data = verify_res.json()
    
    assert res_data["status"] == "FALSE_POSITIVE"
    assert res_data["tool_used"] == "SQLMap"
    assert res_data["evidence"]["execution_status"] == "SUCCESS"
    assert res_data["evidence"]["target_reachable"] is True
    assert res_data["evidence"]["verification_completed"] is True
    assert res_data["evidence"]["vulnerability_detected"] is False
    assert res_data["evidence"]["evidence"] == []
    assert res_data["evidence"]["failure_reason"] is None

def test_unreachable_endpoint_unverifiable(clean_db):
    # Unreachable target (GET /product?id=10 on port 9999) -> UNVERIFIABLE
    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:9999",
                "alerts": [
                    {
                        "alert": "SQL Injection alert",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:9999/product?id=10",
                                "method": "GET",
                                "param": "id",
                                "evidence": "error in SQL syntax"
                            }
                        ]
                    }
                ]
            }
        ]
    }

    # Upload finding
    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_export.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res.status_code == 200
    finding_id = upload_res.json()["ids"][0]

    # Verify finding
    verify_res = client.post(f"/api/verification/verify/{finding_id}")
    assert verify_res.status_code == 200
    res_data = verify_res.json()
    
    assert res_data["status"] == "UNVERIFIABLE"
    assert res_data["tool_used"] == "SQLMap"
    assert res_data["evidence"]["execution_status"] == "FAILED"
    assert res_data["evidence"]["target_reachable"] is False
    assert res_data["evidence"]["verification_completed"] is False
    assert res_data["evidence"]["vulnerability_detected"] is False
