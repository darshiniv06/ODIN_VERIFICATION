import pytest
from app.models.verification_request import VerificationRequestModel
from app.models.database import SessionLocal, Base, engine
from app.verification.verifiers.sqli_verifier import SqliVerifier
from app.verification.verifiers.xss_verifier import XssVerifier
from app.classification.rule_engine import RuleEngine
from app.models.finding import FindingModel

@pytest.fixture
def clean_db():
    db = SessionLocal()
    try:
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)
    finally:
        db.close()
    yield

# ---------------------------------------------------------
# XSS Parameter Binding Tests (Cases A - E)
# ---------------------------------------------------------

def test_xss_param_binding_valid(clean_db):
    """Case A: parameter=q, request parameter=q -> Valid binding."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-XSS-001",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
        http_method="GET",
        verification_metadata={"parameter": "q", "original_parameter": "q"}
    )
    verifier = XssVerifier()
    is_valid, orig, tested, reason = verifier.validate_parameter_binding(req, db)
    assert is_valid is True
    assert orig == "q"
    assert tested == "q"
    db.close()

def test_xss_param_binding_missing(clean_db):
    """Case B: parameter=q, request parameter missing -> UNVERIFIABLE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-XSS-002",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/rest/products/search",
        http_method="GET",
        verification_metadata={"original_parameter": "q"}
    )
    verifier = XssVerifier()
    res = verifier.verify(req, db)
    assert res.status == "UNVERIFIABLE"
    assert res.evidence["parameter_binding_valid"] is False
    assert "could not be bound" in res.evidence["parameter_binding_reason"]
    db.close()

def test_xss_param_binding_empty(clean_db):
    """Case C: parameter=q, request parameter="" -> UNVERIFIABLE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-XSS-003",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/rest/products/search",
        http_method="GET",
        verification_metadata={"parameter": "", "original_parameter": "q"}
    )
    verifier = XssVerifier()
    res = verifier.verify(req, db)
    assert res.status == "UNVERIFIABLE"
    assert res.evidence["parameter_binding_valid"] is False
    db.close()

def test_xss_param_binding_mismatch(clean_db):
    """Case D: parameter=q, request parameter="page" -> UNVERIFIABLE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-XSS-004",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/rest/products/search?page=1",
        http_method="GET",
        verification_metadata={"parameter": "page", "original_parameter": "q"}
    )
    verifier = XssVerifier()
    res = verifier.verify(req, db)
    assert res.status == "UNVERIFIABLE"
    assert res.evidence["parameter_binding_valid"] is False
    assert "does not match" in res.evidence["parameter_binding_reason"]
    db.close()

def test_xss_no_param_required(clean_db):
    """Case E: No parameter required by finding -> Valid."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-XSS-005",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/header-xss",
        http_method="GET",
        verification_metadata={}
    )
    verifier = XssVerifier()
    is_valid, orig, tested, reason = verifier.validate_parameter_binding(req, db)
    assert is_valid is True
    db.close()

# ---------------------------------------------------------
# SQLi Parameter Binding Tests (Cases F - I)
# ---------------------------------------------------------

def test_sqli_param_binding_valid(clean_db):
    """Case F: parameter=email, request parameter=email -> Valid."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-SQLI-001",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_method="POST",
        verification_metadata={"parameter": "email", "original_parameter": "email"}
    )
    verifier = SqliVerifier()
    is_valid, orig, tested, reason = verifier.validate_parameter_binding(req, db)
    assert is_valid is True
    db.close()

def test_sqli_param_binding_missing(clean_db):
    """Case G: parameter=email, request parameter missing -> UNVERIFIABLE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-SQLI-002",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_method="POST",
        verification_metadata={"original_parameter": "email"}
    )
    verifier = SqliVerifier()
    res = verifier.verify(req, db)
    assert res.status == "UNVERIFIABLE"
    assert res.evidence["parameter_binding_valid"] is False
    db.close()

def test_sqli_param_binding_empty(clean_db):
    """Case H: parameter=email, request parameter="" -> UNVERIFIABLE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-SQLI-003",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_method="POST",
        verification_metadata={"parameter": "", "original_parameter": "email"}
    )
    verifier = SqliVerifier()
    res = verifier.verify(req, db)
    assert res.status == "UNVERIFIABLE"
    assert res.evidence["parameter_binding_valid"] is False
    db.close()

def test_sqli_param_binding_mismatch(clean_db):
    """Case I: parameter=email, request parameter="password" -> UNVERIFIABLE."""
    db = SessionLocal()
    req = VerificationRequestModel(
        finding_id="F-SQLI-004",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_method="POST",
        verification_metadata={"parameter": "password", "original_parameter": "email"}
    )
    verifier = SqliVerifier()
    res = verifier.verify(req, db)
    assert res.status == "UNVERIFIABLE"
    assert res.evidence["parameter_binding_valid"] is False
    db.close()

def test_rule_engine_rejects_invalid_parameter_binding():
    """Verifies RuleEngine refuses FALSE_POSITIVE when parameter_binding_valid is False."""
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "confirmed_findings": [],
        "parameter_binding_valid": False
    }
    assert RuleEngine.classify_xss(evidence) == "UNVERIFIABLE"
    assert RuleEngine.classify_sqli(evidence) == "UNVERIFIABLE"
