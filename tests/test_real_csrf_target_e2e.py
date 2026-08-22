import pytest
import shutil
import subprocess
from app.models.database import SessionLocal, Base, engine
from app.models.verification_request import VerificationRequestModel
from app.verification.verifiers.csrf_verifier import CsrfVerifier
from tests.csrf_test_app import CsrfTestServer, VALID_SESSION_COOKIE, VALID_CSRF_TOKEN

@pytest.fixture(scope="module")
def csrf_test_server():
    server = CsrfTestServer(host="127.0.0.1", port=5050)
    server.start()
    yield server
    server.stop()

@pytest.fixture
def clean_db():
    db = SessionLocal()
    try:
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)
    finally:
        db.close()
    yield

def test_real_csrf_e2e_vulnerable_target(csrf_test_server, clean_db):
    """CASE 1: Deliberately vulnerable CSRF endpoint -> REAL Wapiti finding -> TRUE_POSITIVE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-CSRF-E2E-VULN",
        vulnerability_type="CSRF",
        target_url="http://127.0.0.1:5050/vulnerable-form",
        http_method="POST",
        verification_metadata={"parameter": "recipient"},
        cookies={"sessionid": VALID_SESSION_COOKIE},
        body_parameters={"recipient": "attacker", "amount": "1000"}
    )

    verifier = CsrfVerifier()
    result = verifier.verify(req, db)

    assert result is not None
    assert result.verifier == "CsrfVerifier"
    assert result.tool_used == "Wapiti"
    assert result.status == "TRUE_POSITIVE"
    assert result.evidence["tool"] == "Wapiti"
    assert result.evidence["execution_status"] == "SUCCESS"
    assert result.evidence["vulnerability_detected"] is True
    assert len(result.evidence["csrf_findings"]) > 0
    assert result.evidence["request_context_preserved"] is True
    db.close()

def test_real_csrf_e2e_protected_target(csrf_test_server, clean_db):
    """CASE 2: Protected CSRF endpoint -> REAL Wapiti tests token -> 0 findings -> FALSE_POSITIVE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-CSRF-E2E-SAFE",
        vulnerability_type="CSRF",
        target_url="http://127.0.0.1:5050/protected-form",
        http_method="POST",
        verification_metadata={"parameter": "recipient"},
        cookies={"sessionid": VALID_SESSION_COOKIE},
        body_parameters={"recipient": "bob", "amount": "50", "csrf_token": VALID_CSRF_TOKEN}
    )

    verifier = CsrfVerifier()
    result = verifier.verify(req, db)

    assert result is not None
    assert result.verifier == "CsrfVerifier"
    assert result.tool_used == "Wapiti"
    assert result.status == "FALSE_POSITIVE"
    assert result.evidence["tool"] == "Wapiti"
    assert result.evidence["execution_status"] == "SUCCESS"
    assert result.evidence["verification_completed"] is True
    assert result.evidence["vulnerability_detected"] is False
    assert len(result.evidence["csrf_findings"]) == 0
    assert result.evidence["request_context_preserved"] is True
    db.close()

def test_real_csrf_e2e_unverifiable_target(clean_db):
    """CASE 3: Unreachable target or missing context -> UNVERIFIABLE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-CSRF-E2E-UNVERIF",
        vulnerability_type="CSRF",
        target_url="http://127.0.0.1:9999/unreachable",
        http_method="POST",
        verification_metadata={"parameter": "recipient"}
    )

    verifier = CsrfVerifier()
    result = verifier.verify(req, db)

    assert result is not None
    assert result.verifier == "CsrfVerifier"
    assert result.status == "UNVERIFIABLE"
    assert result.evidence["execution_status"] == "FAILED"
    assert result.evidence["target_reachable"] is False
    db.close()
