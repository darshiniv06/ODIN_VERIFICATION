import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.models.database import Base
from app.normalization.normalizer import Normalizer
from app.orchestration.verification_orchestrator import VerificationOrchestrator
from app.classification.rule_engine import RuleEngine
from app.ai.report_explainer import ReportExplainer

# Configure in-memory database engine for integration tests
engine = create_engine("sqlite:///:memory:")
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

@pytest.fixture
def db_session():
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)

def test_full_verification_pipeline(db_session):
    # 1. Scanner Finding Mock Input
    raw_finding = {
        "scanner": "ZAP",
        "title": "SQL Injection alert",
        "severity": "High",
        "confidence": "High",
        "url": "http://localhost:3000/product?id=10&mock_sqli=true", # Contains mock trigger
        "method": "GET",
        "parameter": "id",
        "evidence": "Error signature detected by scanner",
        "raw_finding": {"cweid": "89"}
    }

    # 2. Normalization Layer
    finding_obj = Normalizer.normalize_finding(raw_finding, 1)
    db_session.add(finding_obj)
    db_session.flush()
    
    assert finding_obj.finding_id == "F-001"
    assert finding_obj.vulnerability_type == "SQL_INJECTION"

    # 3. Create VerificationRequest
    req_obj = Normalizer.create_verification_request(finding_obj)
    db_session.add(req_obj)
    db_session.flush()

    assert req_obj.finding_id == "F-001"
    assert req_obj.vulnerability_type == "SQL_INJECTION"

    # 4. Orchestration & Active Verification
    result_obj = VerificationOrchestrator.execute_verification(req_obj, db_session)
    db_session.add(result_obj)
    db_session.flush()

    assert result_obj.status == "TRUE_POSITIVE"
    assert result_obj.verifier == "SqliVerifier"
    assert result_obj.tool_used == "SQLMap"
    assert "mock SQLMap" in result_obj.reason
    assert "AND" in str(result_obj.raw_tool_result)

    # 5. Deterministic Rule Classification Check
    # RuleEngine's public API is per-vuln-type classmethods (classify_sqli/
    # classify_xss/classify_csrf) that take the evidence dict directly, or
    # the instance-level classify(vulnerability_type, evidence) for callers
    # that want the full verdict dict (matched_rule/confidence). There is no
    # classify_result() method -- this test previously called one and would
    # have failed with AttributeError on every run.
    engine_verdict = RuleEngine.classify_sqli(result_obj.evidence)
    assert engine_verdict == "TRUE_POSITIVE"

    # 6. AI Explanation Layer
    explainer = ReportExplainer()
    explanation = explainer.explain_result({
        "vulnerability_type": result_obj.vulnerability_type,
        "status": result_obj.status,
        "verifier": result_obj.verifier,
        "tool_used": result_obj.tool_used,
        "reason": result_obj.reason,
        "evidence": result_obj.evidence,
        "errors": result_obj.errors
    })
    
    assert "TRUE_POSITIVE" in explanation
    assert "SQL_INJECTION" in explanation
    assert "SQLMap" in explanation
