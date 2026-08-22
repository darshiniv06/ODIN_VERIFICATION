import json
import pytest
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.adapters.sqlmap_adapter import SqlMapAdapter
from app.verification.verifiers.sqli_verifier import SqliVerifier

client = TestClient(app)

@pytest.fixture
def clean_db():
    from app.models.database import SessionLocal, Base, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)

def create_mock_request(url="http://127.0.0.1:5000/product?id=10", method="GET", param="id", body=None, headers=None):
    return VerificationRequestModel(
        finding_id="F-TEST-001",
        vulnerability_type="SQL_INJECTION",
        target_url=url,
        http_method=method,
        query_parameters={"id": "10"} if method == "GET" else {},
        body_parameters=body or {},
        headers=headers or {},
        cookies={},
        authentication_context={},
        original_request=f"{method} {url} HTTP/1.1\nHost: 127.0.0.1:5000",
        verification_metadata={"parameter": param}
    )

# 1. Lite positive -> TRUE_POSITIVE, Full not executed
def test_lite_positive_no_escalation():
    adapter = SqlMapAdapter()
    req = create_mock_request()

    mock_lite_res = {
        "status": "TRUE_POSITIVE",
        "evidence": {
            "profile": "LITE",
            "execution_status": "SUCCESS",
            "target_reachable": True,
            "verification_completed": True,
            "parameter_tested": True,
            "vulnerability_detected": True,
            "conclusive": True,
            "techniques_tested": "BEU",
            "details": "SQL Injection confirmed under LITE scan"
        },
        "error": None
    }

    with patch.object(SqlMapAdapter, 'execute', return_value=mock_lite_res) as mock_exec:
        db = MagicMock()
        verifier = SqliVerifier()
        result = verifier.verify(req, db, mode="AUTO")

        assert result.status == "TRUE_POSITIVE"
        assert result.evidence["selected_mode"] == "AUTO"
        assert result.evidence["escalated"] is False
        assert len(result.evidence["executions"]) == 1
        assert mock_exec.call_count == 1

# 2. Lite inconclusive + Full positive -> TRUE_POSITIVE
def test_lite_inconclusive_full_positive():
    req = create_mock_request()

    mock_lite_res = {
        "status": "LITE_INCONCLUSIVE",
        "evidence": {
            "profile": "LITE",
            "execution_status": "SUCCESS",
            "target_reachable": True,
            "verification_completed": True,
            "vulnerability_detected": False,
            "conclusive": False,
            "techniques_tested": "BEU",
            "details": "No SQLi evidence found under LITE"
        },
        "error": None
    }

    mock_full_res = {
        "status": "TRUE_POSITIVE",
        "evidence": {
            "profile": "FULL",
            "execution_status": "SUCCESS",
            "target_reachable": True,
            "verification_completed": True,
            "vulnerability_detected": True,
            "conclusive": True,
            "techniques_tested": "BEUSTQ",
            "details": "SQL Injection confirmed under FULL scan"
        },
        "error": None
    }

    with patch.object(SqlMapAdapter, 'execute', side_effect=[mock_lite_res, mock_full_res]) as mock_exec:
        db = MagicMock()
        verifier = SqliVerifier()
        result = verifier.verify(req, db, mode="AUTO")

        assert result.status == "TRUE_POSITIVE"
        assert result.evidence["selected_mode"] == "AUTO"
        assert result.evidence["escalated"] is True
        assert len(result.evidence["executions"]) == 2
        assert mock_exec.call_count == 2

# 3. Lite inconclusive + Full negative -> FALSE_POSITIVE
def test_lite_inconclusive_full_negative():
    req = create_mock_request()

    mock_lite_res = {
        "status": "LITE_INCONCLUSIVE",
        "evidence": {
            "profile": "LITE",
            "execution_status": "SUCCESS",
            "target_reachable": True,
            "verification_completed": True,
            "vulnerability_detected": False,
            "conclusive": False,
            "techniques_tested": "BEU"
        },
        "error": None
    }

    mock_full_res = {
        "status": "FALSE_POSITIVE",
        "evidence": {
            "profile": "FULL",
            "execution_status": "SUCCESS",
            "target_reachable": True,
            "verification_completed": True,
            "vulnerability_detected": False,
            "conclusive": True,
            "techniques_tested": "BEUSTQ",
            "details": "All tested parameters do not appear to be injectable under FULL scan"
        },
        "error": None
    }

    with patch.object(SqlMapAdapter, 'execute', side_effect=[mock_lite_res, mock_full_res]) as mock_exec:
        db = MagicMock()
        verifier = SqliVerifier()
        result = verifier.verify(req, db, mode="AUTO")

        assert result.status == "FALSE_POSITIVE"
        assert result.evidence["escalated"] is True
        assert len(result.evidence["executions"]) == 2

# 4. Lite failure -> UNVERIFIABLE, Full does not run
def test_lite_failure_unverifiable():
    req = create_mock_request()

    mock_lite_res = {
        "status": "UNVERIFIABLE",
        "evidence": {
            "profile": "LITE",
            "execution_status": "FAILED",
            "target_reachable": False,
            "verification_completed": False,
            "vulnerability_detected": False,
            "conclusive": False,
            "techniques_tested": "BEU"
        },
        "error": "Connection refused"
    }

    with patch.object(SqlMapAdapter, 'execute', return_value=mock_lite_res) as mock_exec:
        db = MagicMock()
        verifier = SqliVerifier()
        result = verifier.verify(req, db, mode="AUTO")

        assert result.status == "UNVERIFIABLE"
        assert result.evidence["escalated"] is False
        assert mock_exec.call_count == 1

# 5. Full failure -> UNVERIFIABLE
def test_full_failure_unverifiable():
    req = create_mock_request()

    mock_lite_res = {
        "status": "LITE_INCONCLUSIVE",
        "evidence": {"profile": "LITE", "execution_status": "SUCCESS", "target_reachable": True, "verification_completed": True, "conclusive": False}
    }
    mock_full_res = {
        "status": "UNVERIFIABLE",
        "evidence": {"profile": "FULL", "execution_status": "FAILED", "target_reachable": False, "verification_completed": False, "conclusive": False},
        "error": "Target server crashed"
    }

    with patch.object(SqlMapAdapter, 'execute', side_effect=[mock_lite_res, mock_full_res]):
        db = MagicMock()
        verifier = SqliVerifier()
        result = verifier.verify(req, db, mode="AUTO")

        assert result.status == "UNVERIFIABLE"

# 6. Target unreachable -> UNVERIFIABLE
def test_unreachable_target_unverifiable():
    req = create_mock_request(url="http://192.168.254.254/path")

    db = MagicMock()
    verifier = SqliVerifier()
    result = verifier.verify(req, db, mode="AUTO")

    assert result.status == "UNVERIFIABLE"
    assert "Blocked by scope policy" in result.evidence["reason"] or "Scope" in result.reason

# 7 & 8. Request Replay Fidelity Preservation in POST JSON & GET
def test_replay_fidelity_preservation():
    post_req = create_mock_request(
        url="http://127.0.0.1:5000/rest/user/login",
        method="POST",
        param="email",
        body={"email": "test@test.com", "password": "123"},
        headers={"Content-Type": "application/json"}
    )

    mock_res = {
        "status": "TRUE_POSITIVE",
        "evidence": {
            "profile": "LITE",
            "execution_status": "SUCCESS",
            "target": "http://127.0.0.1:5000/rest/user/login",
            "method": "POST",
            "parameter": "email",
            "target_reachable": True,
            "verification_completed": True,
            "vulnerability_detected": True,
            "conclusive": True,
            "techniques_tested": "BEU"
        }
    }

    with patch.object(SqlMapAdapter, 'execute', return_value=mock_res) as mock_exec:
        db = MagicMock()
        verifier = SqliVerifier()
        res = verifier.verify(post_req, db, mode="LITE")

        # Verify adapter was invoked with request containing original POST JSON attributes
        called_req = mock_exec.call_args[0][0]
        assert called_req.http_method == "POST"
        assert called_req.body_parameters == {"email": "test@test.com", "password": "123"}
        assert called_req.headers["Content-Type"] == "application/json"
        assert "POST http://127.0.0.1:5000/rest/user/login" in res.request_summary

# 9. Manual Lite mode -> Full never runs automatically
def test_manual_lite_mode():
    req = create_mock_request()
    mock_lite_res = {
        "status": "LITE_INCONCLUSIVE",
        "evidence": {"profile": "LITE", "execution_status": "SUCCESS", "target_reachable": True, "verification_completed": True, "conclusive": False}
    }

    with patch.object(SqlMapAdapter, 'execute', return_value=mock_lite_res) as mock_exec:
        db = MagicMock()
        verifier = SqliVerifier()
        result = verifier.verify(req, db, mode="LITE")

        assert result.evidence["selected_mode"] == "LITE"
        assert result.evidence["escalated"] is False
        assert mock_exec.call_count == 1

# 10. Manual Full mode -> Lite is skipped
def test_manual_full_mode():
    req = create_mock_request()
    mock_full_res = {
        "status": "FALSE_POSITIVE",
        "evidence": {"profile": "FULL", "execution_status": "SUCCESS", "target_reachable": True, "verification_completed": True, "conclusive": True, "techniques_tested": "BEUSTQ"}
    }

    with patch.object(SqlMapAdapter, 'execute', return_value=mock_full_res) as mock_exec:
        db = MagicMock()
        verifier = SqliVerifier()
        result = verifier.verify(req, db, mode="FULL")

        assert result.evidence["selected_mode"] == "FULL"
        assert result.evidence["executed_mode"] == "FULL"
        assert result.evidence["escalated"] is False
        assert mock_exec.call_args[0][1] == settings.SQLI_FULL_PROFILE

# 11 & 12. Auto Mode & Escalation
def test_auto_mode_escalation_flow():
    req = create_mock_request()
    mock_lite = {"status": "LITE_INCONCLUSIVE", "evidence": {"profile": "LITE", "execution_status": "SUCCESS", "target_reachable": True, "verification_completed": True, "conclusive": False}}
    mock_full = {"status": "TRUE_POSITIVE", "evidence": {"profile": "FULL", "execution_status": "SUCCESS", "target_reachable": True, "verification_completed": True, "vulnerability_detected": True, "confirmed_injections": [{"parameter": "id"}]}}

    with patch.object(SqlMapAdapter, 'execute', side_effect=[mock_lite, mock_full]):
        db = MagicMock()
        verifier = SqliVerifier()
        res = verifier.verify(req, db, mode="AUTO")

        assert res.evidence["selected_mode"] == "AUTO"
        assert res.evidence["escalated"] is True
        assert len(res.evidence["executions"]) == 2
        assert res.evidence["executions"][0]["profile"] == "LITE"
        assert res.evidence["executions"][1]["profile"] == "FULL"
