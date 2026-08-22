import time
import json
import html
import threading
import subprocess
import pytest
import requests
from uvicorn import Config, Server
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient

from app.main import app as main_app
from app.config import settings
from app.adapters.dalfox_adapter import DalfoxAdapter
from app.models.database import SessionLocal, Base, engine
from app.verification.verifiers.xss_verifier import XssVerifier
from app.classification.rule_engine import RuleEngine

# ---------------------------------------------------------
# Local Controlled XSS Target Application (Port 5002)
# ---------------------------------------------------------
xss_app = FastAPI(title="Controlled XSS Test Target")

@xss_app.get("/xss-search")
def vulnerable_xss_endpoint(name: str = ""):
    """
    Intentionally vulnerable Reflected XSS endpoint (Unescaped parameter reflection in HTML and inline script context).
    """
    content = f"""<!DOCTYPE html>
<html>
<head><title>Search Page</title></head>
<body>
    <h1>Search results for: {name}</h1>
    <script>
        var query = "{name}";
        console.log("Searching for " + query);
    </script>
    <p>No results found for query.</p>
</body>
</html>"""
    return Response(content=content, media_type="text/html")

@xss_app.get("/safe-xss-search")
def safe_xss_endpoint(name: str = ""):
    """
    Safe control endpoint (Proper HTML entity output escaping).
    """
    escaped_name = html.escape(name)
    content = f"""<!DOCTYPE html>
<html>
<head><title>Safe Search Page</title></head>
<body>
    <h1>Search results for: {escaped_name}</h1>
    <p>No results found for query.</p>
</body>
</html>"""
    return Response(content=content, media_type="text/html")

class UvicornXssServer(threading.Thread):
    def __init__(self, app, host="127.0.0.1", port=5002):
        super().__init__()
        self.server = Server(Config(app=app, host=host, port=port, log_level="error"))
        self.daemon = True

    def run(self):
        self.server.run()

    def stop(self):
        self.server.should_exit = True

@pytest.fixture(scope="module")
def setup_real_dalfox_services():
    """
    Starts REAL controlled XSS target server on port 5002 and verifies Dalfox executable availability.
    """
    # 1. Verify real Dalfox executable exists
    if not settings.is_dalfox_available():
        pytest.fail(f"REAL Dalfox executable missing at: {settings.DALFOX_PATH}")

    # 2. Start Controlled Target Server on port 5002
    server = UvicornXssServer(xss_app, port=5002)
    server.start()

    target_up = False
    for _ in range(10):
        try:
            res = requests.get("http://127.0.0.1:5002/xss-search?name=test", timeout=1)
            if res.status_code == 200:
                target_up = True
                break
        except Exception:
            time.sleep(0.5)

    if not target_up:
        pytest.fail("Failed to start local controlled XSS target server on port 5002.")

    yield

    # Cleanup
    server.stop()

@pytest.fixture
def clean_db():
    db = SessionLocal()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    db.close()

# ---------------------------------------------------------
# REAL Dalfox End-to-End Test 1: Vulnerable Reflected XSS Target
# ---------------------------------------------------------
def test_real_dalfox_vulnerable_target_e2e(setup_real_dalfox_services, clean_db):
    """
    GENUINE REAL DALFOX E2E TEST:
    Executes actual dalfox.exe binary against http://127.0.0.1:5002/xss-search?name=test.
    Verifies that real Dalfox scans target, detects reflected XSS payload, produces raw JSON output,
    passes evidence to RuleEngine.classify_xss(), and returns TRUE_POSITIVE without using _execute_mock().
    """
    client = TestClient(main_app)
    
    # Target URL omits all mock keywords to ensure real binary execution
    target_url = "http://127.0.0.1:5002/xss-search?name=test"

    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:5002",
                "alerts": [
                    {
                        "alert": "Cross Site Scripting (Reflected)",
                        "riskdesc": "High (High)",
                        "confidence": "High",
                        "instances": [
                            {
                                "uri": target_url,
                                "method": "GET",
                                "param": "name",
                                "evidence": "<script>alert(1)</script>"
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
        files={"file": ("zap_xss.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res.status_code == 200
    finding_id = upload_res.json()["ids"][0]

    # Verify finding via API using REAL Dalfox
    verify_res = client.post(f"/api/verification/verify/{finding_id}")
    assert verify_res.status_code == 200
    res_data = verify_res.json()

    # Assertions proving REAL Dalfox execution
    assert res_data["status"] == "TRUE_POSITIVE"
    assert res_data["tool_used"] == "Dalfox"

    evidence = res_data["evidence"]
    assert evidence["execution_status"] == "SUCCESS"
    assert evidence["target_reachable"] is True
    assert evidence["verification_completed"] is True
    assert evidence["raw_output_parsed"] is True
    assert evidence["vulnerability_detected"] is True
    assert "mock" not in str(evidence.get("details", "")).lower()

    # Verify real findings array parsed from real Dalfox JSON stdout
    confirmed_findings = evidence.get("confirmed_findings") or evidence.get("findings") or []
    assert len(confirmed_findings) > 0
    assert confirmed_findings[0].get("param") == "name" or "name" in str(confirmed_findings[0])

    # Verify verdict was calculated by RuleEngine from evidence
    rule_verdict = RuleEngine.classify_xss(evidence)
    assert rule_verdict == "TRUE_POSITIVE"
    assert res_data["status"] == rule_verdict

# ---------------------------------------------------------
# REAL Dalfox End-to-End Test 2: Safe HTML Escaped Target
# ---------------------------------------------------------
def test_real_dalfox_safe_target_e2e(setup_real_dalfox_services, clean_db):
    """
    GENUINE REAL DALFOX E2E TEST (Negative Control):
    Executes actual dalfox.exe binary against http://127.0.0.1:5002/safe-xss-search?name=test.
    Verifies that real Dalfox scans target, finds 0 XSS reflections, passes evidence to RuleEngine,
    and returns FALSE_POSITIVE without using _execute_mock().
    """
    client = TestClient(main_app)
    
    target_url = "http://127.0.0.1:5002/safe-xss-search?name=test"

    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:5002",
                "alerts": [
                    {
                        "alert": "Cross Site Scripting (Reflected)",
                        "riskdesc": "High (High)",
                        "confidence": "High",
                        "instances": [
                            {
                                "uri": target_url,
                                "method": "GET",
                                "param": "name",
                                "evidence": "<script>alert(1)</script>"
                            }
                        ]
                    }
                ]
            }
        ]
    }

    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_xss_safe.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res.status_code == 200
    finding_id = upload_res.json()["ids"][0]

    # Verify finding via API using REAL Dalfox
    verify_res = client.post(f"/api/verification/verify/{finding_id}")
    assert verify_res.status_code == 200
    res_data = verify_res.json()

    # Assertions proving REAL Dalfox execution on safe target
    assert res_data["status"] == "FALSE_POSITIVE"
    assert res_data["tool_used"] == "Dalfox"

    evidence = res_data["evidence"]
    assert evidence["execution_status"] == "SUCCESS"
    assert evidence["target_reachable"] is True
    assert evidence["verification_completed"] is True
    assert evidence["vulnerability_detected"] is False
    assert "mock" not in str(evidence.get("details", "")).lower()

    confirmed_findings = evidence.get("confirmed_findings") or evidence.get("findings") or []
    assert len(confirmed_findings) == 0

    rule_verdict = RuleEngine.classify_xss(evidence)
    assert rule_verdict == "FALSE_POSITIVE"
    assert res_data["status"] == rule_verdict
