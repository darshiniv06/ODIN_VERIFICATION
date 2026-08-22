import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.api.routes_targets import validate_target_url, probe_target_reachability
from app.classification.rule_engine import RuleEngine
from app.models.verification_request import VerificationRequestModel
from fastapi import HTTPException

client = TestClient(app)

def test_valid_local_url_validation():
    """Verify valid local HTTP URL passes syntax validation."""
    clean = validate_target_url("http://127.0.0.1:3000/rest/user/login")
    assert clean == "http://127.0.0.1:3000/rest/user/login"

def test_valid_remote_https_url_validation():
    """Verify valid remote HTTPS URL passes syntax validation."""
    clean = validate_target_url("https://example.test/api/v1/resource")
    assert clean == "https://example.test/api/v1/resource"

def test_malformed_url_rejection():
    """Verify malformed URLs without hostname or netloc are rejected."""
    with pytest.raises(HTTPException) as exc_info:
        validate_target_url("http://")
    assert exc_info.value.status_code == 400

def test_unsupported_protocol_rejection():
    """Verify non-HTTP/HTTPS protocols (file://, ftp://, gopher://) are rejected."""
    for bad_url in ["file:///etc/passwd", "ftp://ftp.example.test/file.txt", "gopher://127.0.0.1"]:
        with pytest.raises(HTTPException) as exc_info:
            validate_target_url(bad_url)
        assert exc_info.value.status_code == 400
        assert "Only HTTP and HTTPS target URLs are allowed" in exc_info.value.detail

def test_authorization_confirmation_required():
    """Verify API rejects target creation if authorization_confirmed is False."""
    res = client.post("/api/targets", json={
        "name": "Unauthorized Test",
        "url": "http://127.0.0.1:8080",
        "target_type": "LOCAL",
        "authorization_confirmed": False
    })
    assert res.status_code == 400
    assert "authorization confirmation is required" in res.json()["detail"].lower()

def test_target_creation_and_persistence():
    """Verify creating a valid target persists it to database."""
    res = client.post("/api/targets", json={
        "name": "Staging Remote Target",
        "url": "https://httpbin.org/get",
        "target_type": "REMOTE",
        "authorization_confirmed": True
    })
    assert res.status_code == 200
    data = res.json()
    assert data["target_id"].startswith("TGT-")
    assert data["name"] == "Staging Remote Target"
    assert data["url"] == "https://httpbin.org/get"
    assert data["target_type"] == "REMOTE"
    assert data["authorization_confirmed"] is True

    # Retrieve target by list endpoint
    list_res = client.get("/api/targets")
    assert list_res.status_code == 200
    targets = list_res.json()
    assert any(t["target_id"] == data["target_id"] for t in targets)

def test_target_selection():
    """Verify selecting active target context via API."""
    create_res = client.post("/api/targets", json={
        "name": "Local Juice Target",
        "url": "http://127.0.0.1:3000",
        "target_type": "LOCAL",
        "authorization_confirmed": True
    })
    assert create_res.status_code == 200
    target_id = create_res.json()["target_id"]

    sel_res = client.post("/api/targets/select", json={"target_id": target_id})
    assert sel_res.status_code == 200
    assert sel_res.json()["target"]["target_id"] == target_id

    cur_res = client.get("/api/targets/selected/current")
    assert cur_res.status_code == 200
    assert cur_res.json()["target"]["target_id"] == target_id

def test_reachability_probe_endpoint():
    """Verify on-demand reachability check endpoint."""
    create_res = client.post("/api/targets", json={
        "name": "Probe Target",
        "url": "http://127.0.0.1:3000",
        "target_type": "LOCAL",
        "authorization_confirmed": True
    })
    target_id = create_res.json()["target_id"]

    probe_res = client.post(f"/api/targets/{target_id}/check-reachability")
    assert probe_res.status_code == 200
    assert "is_reachable" in probe_res.json()

def test_verification_request_target_propagation():
    """Verify exact target URL propagates cleanly to VerificationRequest model without mutation."""
    req = VerificationRequestModel(
        finding_id="F-TGT-PROP-01",
        vulnerability_type="SQL_INJECTION",
        target_url="https://example.test/login",
        http_method="POST",
        verification_metadata={"parameter": "email"}
    )
    assert req.target_url == "https://example.test/login"
    assert req.vulnerability_type == "SQL_INJECTION"

def test_core_verification_unmodified():
    """Confirm RuleEngine classification for SQLi, XSS, and CSRF remains untouched."""
    sqli_ev = {
        "tool": "SQLMap",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "vulnerability_detected": True,
        "conclusive": True,
        "evidence": ["Parameter 'id' is vulnerable."]
    }
    assert RuleEngine.classify_sqli(sqli_ev) == "TRUE_POSITIVE"

    xss_ev = {
        "tool": "Dalfox",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "vulnerability_detected": True,
        "confirmed_findings": [{"param": "q"}]
    }
    assert RuleEngine.classify_xss(xss_ev) == "TRUE_POSITIVE"

    csrf_ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "vulnerability_detected": True,
        "context_preserved": True,
        "session_available": True,
        "crawl_completed": True,
        "csrf_findings": [{"url": "http://127.0.0.1:5050/transfer"}]
    }
    assert RuleEngine.classify_csrf(csrf_ev) == "TRUE_POSITIVE"
