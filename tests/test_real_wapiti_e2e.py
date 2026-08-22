import pytest
import shutil
import subprocess
from app.models.database import SessionLocal, Base, engine
from app.models.verification_request import VerificationRequestModel
from app.adapters.wapiti_adapter import WapitiAdapter
from app.verification.verifiers.csrf_verifier import CsrfVerifier
from app.classification.rule_engine import RuleEngine
from app.reporting.evidence_report_generator import EvidenceReportGenerator

@pytest.fixture
def clean_db():
    db = SessionLocal()
    try:
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)
    finally:
        db.close()
    yield

def test_real_wapiti_executable_availability():
    """Verify REAL Wapiti executable is installed and returns version."""
    from app.config import settings
    assert settings.is_wapiti_available(), "Wapiti executable must be installed in system PATH."
    bin_path = shutil.which(settings.WAPITI_PATH) or shutil.which("wapiti.exe") or "wapiti"
    import os
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    res = subprocess.run([bin_path, "--version"], capture_output=True, encoding="utf-8", errors="ignore", env=env, timeout=10)
    assert res.returncode == 0
    assert "3.3." in res.stdout or "Wapiti" in res.stdout

def test_real_wapiti_e2e_execution(clean_db):
    """Executes REAL Wapiti scan against local target endpoint."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-CSRF-REAL-01",
        vulnerability_type="CSRF",
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_method="POST",
        verification_metadata={"parameter": "email"},
        cookies={"session": "testsession123"},
        headers={"User-Agent": "Pytest-Audit"},
        body_parameters={"email": "admin@juice-sh.op", "password": "admin"}
    )
    
    verifier = CsrfVerifier()
    result = verifier.verify(req, db)
    
    assert result is not None
    assert result.verifier == "CsrfVerifier"
    assert result.tool_used == "Wapiti"
    assert result.status in ("FALSE_POSITIVE", "TRUE_POSITIVE", "UNVERIFIABLE")
    assert result.evidence["tool"] == "Wapiti"
    
    if result.evidence.get("target_reachable"):
        assert result.evidence["execution_status"] == "SUCCESS"
        assert result.evidence["raw_output_parsed"] is True
    else:
        assert result.evidence["execution_status"] == "FAILED"
        assert result.status == "UNVERIFIABLE"
    db.close()

def test_wapiti_adapter_request_preservation():
    """Verifies WapitiAdapter preserves cookies, headers, and body parameters."""
    adapter = WapitiAdapter()
    req = VerificationRequestModel(
        finding_id="F-CSRF-CTX-01",
        vulnerability_type="CSRF",
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_method="POST",
        verification_metadata={"parameter": "email"},
        cookies={"sessionid": "abc123xyz"},
        headers={"Authorization": "Bearer testtoken"},
        body_parameters={"email": "user@test.com", "action": "update"}
    )
    res = adapter.execute(req)
    ev = res["evidence"]
    assert "cookies_forwarded" in ev
    assert "headers_forwarded" in ev
    assert "body_forwarded" in ev
    assert "request_context_preserved" in ev
    if ev.get("target_reachable"):
        assert ev["cookies_forwarded"] is True
        assert ev["headers_forwarded"] is True
        assert ev["body_forwarded"] is True
        assert ev["request_context_preserved"] is True
    else:
        assert ev["execution_status"] == "FAILED"

# ---------------------------------------------------------
# CSRF Classification Matrix Tests (Cases A - J)
# ---------------------------------------------------------

def test_csrf_case_a_true_positive():
    """Case A: Confirmed Wapiti CSRF finding -> TRUE_POSITIVE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": True,
        "csrf_findings": [{"url": "http://127.0.0.1:3000/change-password", "method": "POST"}]
    }
    assert RuleEngine.classify_csrf(ev) == "TRUE_POSITIVE"

def test_csrf_case_b_false_positive():
    """Case B: Adequately analyzed safe endpoint -> FALSE_POSITIVE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "csrf_findings": [],
        "request_context_preserved": True,
        "session_context_available": True,
        "state_changing_indicated": True,
        "crawl_completed": True,
        "crawled_pages_nbr": 1
    }
    assert RuleEngine.classify_csrf(ev) == "FALSE_POSITIVE"

def test_csrf_case_c_missing_session_context():
    """Case C: Missing session context -> UNVERIFIABLE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "csrf_findings": [],
        "session_context_available": False
    }
    assert RuleEngine.classify_csrf(ev) == "UNVERIFIABLE"

def test_csrf_case_d_missing_request_body():
    """Case D: Request context not preserved -> UNVERIFIABLE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "csrf_findings": [],
        "request_context_preserved": False
    }
    assert RuleEngine.classify_csrf(ev) == "UNVERIFIABLE"

def test_csrf_case_e_missing_cookies():
    """Case E: Missing cookies -> UNVERIFIABLE when authentication depends on cookies."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "csrf_findings": [],
        "cookies_forwarded": False,
        "session_context_available": False
    }
    assert RuleEngine.classify_csrf(ev) == "UNVERIFIABLE"

def test_csrf_case_f_wapiti_failure():
    """Case F: Wapiti execution failure -> UNVERIFIABLE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "FAILED",
        "target_reachable": True,
        "raw_output_parsed": False,
        "verification_completed": False,
        "csrf_findings": []
    }
    assert RuleEngine.classify_csrf(ev) == "UNVERIFIABLE"

def test_csrf_case_g_target_unreachable():
    """Case G: Target unreachable -> UNVERIFIABLE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "FAILED",
        "target_reachable": False,
        "raw_output_parsed": False,
        "verification_completed": False,
        "csrf_findings": []
    }
    assert RuleEngine.classify_csrf(ev) == "UNVERIFIABLE"

def test_csrf_case_h_incomplete_crawl():
    """Case H: Incomplete crawl/form discovery -> UNVERIFIABLE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "csrf_findings": [],
        "crawl_completed": False,
        "crawled_pages_nbr": 0,
        "forms_discovered": 0
    }
    assert RuleEngine.classify_csrf(ev) == "UNVERIFIABLE"

def test_csrf_case_i_zero_findings_insufficient_evidence():
    """Case I: Zero findings with insufficient evidence -> UNVERIFIABLE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "csrf_findings": []
        # Missing request_context_preserved, session_context_available, crawl_completed
    }
    assert RuleEngine.classify_csrf(ev) == "UNVERIFIABLE"

def test_csrf_case_j_request_context_mismatch():
    """Case J: Parameter binding mismatch -> UNVERIFIABLE."""
    ev = {
        "tool": "Wapiti",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "parameter_binding_valid": False,
        "vulnerability_detected": False,
        "csrf_findings": []
    }
    assert RuleEngine.classify_csrf(ev) == "UNVERIFIABLE"
