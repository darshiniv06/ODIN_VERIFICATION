import time
import json
import sqlite3
import threading
import subprocess
import pytest
import requests
from uvicorn import Config, Server
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient

from app.main import app as main_app
from app.harness.tool_manager import ToolManager
from app.adapters.sqlmap_adapter import SqlMapAdapter
from app.models.database import SessionLocal, Base, engine
from app.models.verification_request import VerificationRequestModel
from app.verification.verifiers.sqli_verifier import SqliVerifier
from app.classification.rule_engine import RuleEngine

# ---------------------------------------------------------
# Local Vulnerable & Safe Target Server Setup (Port 5003)
# ---------------------------------------------------------
target_app = FastAPI(title="Controlled Test Target")

# Create in-memory SQLite DB for vulnerable server
conn = sqlite3.connect(":memory:", check_same_thread=False)
cursor = conn.cursor()
cursor.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT);")
cursor.execute("INSERT INTO products VALUES (10, 'Gaming Laptop', 'High-end specs');")
cursor.execute("INSERT INTO products VALUES (20, 'Wireless Mouse', 'Ergonomic mouse');")
conn.commit()

@target_app.get("/product")
def vulnerable_product_endpoint(id: str):
    """
    Intentionally vulnerable SQL Injection endpoint (Unsanitized direct SQL query).
    """
    query = f"SELECT id, name, description FROM products WHERE id = {id}"
    try:
        cur = conn.cursor()
        cur.execute(query)
        rows = cur.fetchall()
        return {"status": "success", "data": rows}
    except Exception as e:
        return Response(content=f"Database error: {str(e)}", status_code=500, media_type="text/plain")

@target_app.get("/safe-search")
def safe_search_endpoint(q: str):
    """
    Safe non-vulnerable endpoint (Parameterized SQL query).
    """
    query = "SELECT id, name, description FROM products WHERE name LIKE ?"
    cur = conn.cursor()
    cur.execute(query, (f"%{q}%",))
    rows = cur.fetchall()
    return {"status": "success", "data": rows}

class UvicornTestServer(threading.Thread):
    def __init__(self, app, host="127.0.0.1", port=5003):
        super().__init__()
        self.server = Server(Config(app=app, host=host, port=port, log_level="error"))
        self.daemon = True

    def run(self):
        self.server.run()

    def stop(self):
        self.server.should_exit = True

@pytest.fixture(scope="module")
def setup_real_services():
    """
    Starts REAL vulnerable target server on port 5003 and REAL sqlmapapi process on port 8775.
    Ensures complete cleanup after test module execution.
    """
    # 1. Start Vulnerable Target Server on port 5003
    target_server = UvicornTestServer(target_app, port=5003)
    target_server.start()

    # Wait for target server to listen
    target_up = False
    for _ in range(10):
        try:
            res = requests.get("http://127.0.0.1:5003/product?id=10", timeout=1)
            if res.status_code == 200:
                target_up = True
                break
        except Exception:
            time.sleep(0.5)

    if not target_up:
        pytest.fail("Failed to start local controlled vulnerable target server on port 5003.")

    # 2. Start REAL SQLMap API on port 8775
    tool_mgr = ToolManager()
    status = tool_mgr.start_sqlmap_api()
    if status not in ("RUNNING", "ALREADY_RUNNING"):
        target_server.stop()
        pytest.fail(f"Failed to start REAL sqlmapapi process. Status returned: {status}")

    # Verify SQLMap API health check directly
    health = tool_mgr.check_api_health()
    if health != "RUNNING":
        tool_mgr.stop_sqlmap_api()
        target_server.stop()
        pytest.fail(f"REAL SQLMap API health check failed. Status: {health}")

    yield tool_mgr

    # Cleanup
    tool_mgr.stop_sqlmap_api()
    target_server.stop()

@pytest.fixture
def clean_db():
    db = SessionLocal()
    try:
        db.execute(sqlite3.connect(":memory:").cursor().execute("SELECT 1"))
    except Exception:
        pass
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    db.close()

# ---------------------------------------------------------
# REAL SQLMap End-to-End Test 1: Vulnerable Target (TRUE_POSITIVE)
# ---------------------------------------------------------
def test_real_sqlmap_vulnerable_target_e2e(setup_real_services, clean_db):
    """
    GENUINE REAL E2E TEST:
    Executes real sqlmapapi against http://127.0.0.1:5003/product?id=10.
    Verifies that real SQLMap scans target, detects SQLite injection, passes evidence to RuleEngine,
    and returns TRUE_POSITIVE without using _execute_mock().
    """
    client = TestClient(main_app)
    
    # 1. Target URL must NOT contain mock keywords to ensure no mock fallback
    target_url = "http://127.0.0.1:5003/product?id=10"

    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:5003",
                "alerts": [
                    {
                        "alert": "SQL Injection alert",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": target_url,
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

    # Upload ZAP scan report finding
    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_sqli.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res.status_code == 200
    finding_id = upload_res.json()["ids"][0]

    # Verify finding via API using REAL SQLMap (mode=LITE)
    verify_res = client.post(f"/api/verification/verify/{finding_id}?mode=LITE")
    assert verify_res.status_code == 200
    res_data = verify_res.json()

    # Assertions proving REAL SQLMap execution
    assert res_data["status"] == "TRUE_POSITIVE"
    assert res_data["tool_used"] == "SQLMap"

    evidence = res_data["evidence"]
    assert evidence["execution_status"] == "SUCCESS"
    assert evidence["target_reachable"] is True
    assert evidence["verification_completed"] is True
    assert evidence["vulnerability_detected"] is True
    assert evidence["task_id"] is not None  # Real SQLMap task ID generated by sqlmapapi
    assert "mock" not in str(evidence.get("details", "")).lower()

    # Verify real injections array parsed from real SQLMap output
    confirmed_injections = evidence.get("confirmed_injections") or evidence.get("injections") or []
    assert len(confirmed_injections) > 0
    assert confirmed_injections[0]["parameter"] == "id"
    assert confirmed_injections[0]["place"] == "GET"

    # Verify final verdict was produced by RuleEngine from standardized evidence
    rule_verdict = RuleEngine.classify_sqli(evidence)
    assert rule_verdict == "TRUE_POSITIVE"
    assert res_data["status"] == rule_verdict

# ---------------------------------------------------------
# REAL SQLMap End-to-End Test 2: Safe Target (FALSE_POSITIVE)
# ---------------------------------------------------------
def test_real_sqlmap_safe_target_e2e(setup_real_services, clean_db):
    """
    GENUINE REAL E2E TEST (Negative Control):
    Executes real sqlmapapi against http://127.0.0.1:5003/safe-search?q=test under FULL scan.
    Verifies that real SQLMap scans target, finds 0 injections, passes evidence to RuleEngine,
    and returns FALSE_POSITIVE without using _execute_mock().
    """
    client = TestClient(main_app)
    
    target_url = "http://127.0.0.1:5003/safe-search?q=test"

    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:5003",
                "alerts": [
                    {
                        "alert": "SQL Injection alert",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": target_url,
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

    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_safe.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res.status_code == 200
    finding_id = upload_res.json()["ids"][0]

    # Verify finding via API using REAL SQLMap (mode=FULL)
    verify_res = client.post(f"/api/verification/verify/{finding_id}?mode=FULL")
    assert verify_res.status_code == 200
    res_data = verify_res.json()

    # Assertions proving REAL SQLMap execution on safe target
    assert res_data["status"] == "FALSE_POSITIVE"
    assert res_data["tool_used"] == "SQLMap"

    evidence = res_data["evidence"]
    assert evidence["execution_status"] == "SUCCESS"
    assert evidence["target_reachable"] is True
    assert evidence["verification_completed"] is True
    assert evidence["vulnerability_detected"] is False
    assert evidence["task_id"] is not None  # Real SQLMap task ID generated by sqlmapapi
    assert "mock" not in str(evidence.get("details", "")).lower()

    confirmed_injections = evidence.get("confirmed_injections") or evidence.get("injections") or []
    assert len(confirmed_injections) == 0

    rule_verdict = RuleEngine.classify_sqli(evidence)
    assert rule_verdict == "FALSE_POSITIVE"
    assert res_data["status"] == rule_verdict
