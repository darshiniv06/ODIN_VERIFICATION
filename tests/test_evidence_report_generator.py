import pytest
from app.models.verification_request import VerificationRequestModel
from app.reporting.evidence_report_generator import EvidenceReportGenerator
from app.ai.report_explainer import ReportExplainer

# ---------------------------------------------------------
# Test Cases for EvidenceReportGenerator
# ---------------------------------------------------------

def test_xss_false_positive_report_with_total_requests():
    """Requirement 8A & 8D: Tests XSS FALSE_POSITIVE with total_requests=181."""
    request = VerificationRequestModel(
        finding_id="F-101",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
        http_method="GET",
        verification_metadata={"parameter": "q"}
    )
    evidence = {
        "tool": "Dalfox",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "verification_completed": True,
        "raw_output_parsed": True,
        "vulnerability_detected": False,
        "confirmed_findings": [],
        "total_requests": 181,
        "scan_duration_ms": 4827
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "FALSE_POSITIVE")

    assert report["verdict"] == "FALSE_POSITIVE"
    assert report["evidence_strength"] == "HIGH"
    assert "PARAMETER_TESTED" in report["reason_codes"]
    assert "NO_CONFIRMED_XSS" in report["reason_codes"]
    assert "NO_EXECUTABLE_REFLECTION" not in report["reason_codes"]  # Requirement 8C
    assert "completed 181 HTTP verification requests" in report["summary"]  # Requirement 8D
    assert "Dalfox completed the verification without detecting a confirmed XSS finding." in report["why_not_true_positive"]

def test_xss_false_positive_report_without_total_requests():
    """Requirement 8B & 8E: Tests XSS FALSE_POSITIVE without total_requests."""
    request = VerificationRequestModel(
        finding_id="F-101b",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
        http_method="GET",
        verification_metadata={"parameter": "q"}
    )
    evidence = {
        "tool": "Dalfox",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "verification_completed": True,
        "raw_output_parsed": True,
        "vulnerability_detected": False,
        "confirmed_findings": []
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "FALSE_POSITIVE")

    assert report["verdict"] == "FALSE_POSITIVE"
    assert "NO_EXECUTABLE_REFLECTION" not in report["reason_codes"]  # Requirement 8C
    assert "completed successfully without reproducing" in report["summary"]  # Requirement 8E
    assert "requests" not in report["summary"]  # Requirement 8E: No invented request count

def test_no_response_context_claims_without_evidence():
    """Requirement 8F: Verifies no response-context claims generated without response-context evidence."""
    request = VerificationRequestModel(
        finding_id="F-101c",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
        http_method="GET",
        verification_metadata={"parameter": "q"}
    )
    evidence = {
        "tool": "Dalfox",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "verification_completed": True,
        "raw_output_parsed": True,
        "vulnerability_detected": False,
        "confirmed_findings": []
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "FALSE_POSITIVE")

    for why_not in report["why_not_true_positive"]:
        assert "HTML/JavaScript reflection context" not in why_not
    for ind in report["evidence_indicators"]:
        assert "zero executable XSS reflections" not in ind

def test_xss_true_positive_report():
    request = VerificationRequestModel(
        finding_id="F-102",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:5002/xss-search?name=test",
        http_method="GET",
        verification_metadata={"parameter": "name"}
    )
    evidence = {
        "tool": "Dalfox",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "verification_completed": True,
        "raw_output_parsed": True,
        "vulnerability_detected": True,
        "confirmed_findings": [{"param": "name", "type": "VULNERABILITY", "payload": "<script>alert(1)</script>"}]
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "TRUE_POSITIVE")

    assert report["verdict"] == "TRUE_POSITIVE"
    assert report["evidence_strength"] == "HIGH"
    assert "CONFIRMED_XSS_DETECTED" in report["reason_codes"]
    assert "EXECUTABLE_REFLECTION_OBSERVED" in report["reason_codes"]
    assert len(report["why_not_true_positive"]) == 0
    assert "name" in report["recommendation"]

def test_xss_unverifiable_report():
    request = VerificationRequestModel(
        finding_id="F-103",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:9999/xss",
        http_method="GET",
        verification_metadata={"parameter": "q"}
    )
    evidence = {
        "tool": "Dalfox",
        "execution_status": "FAILED",
        "target_reachable": False,
        "verification_completed": False,
        "raw_output_parsed": False,
        "vulnerability_detected": False,
        "failure_reason": "Connection refused"
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "UNVERIFIABLE")

    assert report["verdict"] == "UNVERIFIABLE"
    assert report["evidence_strength"] == "LOW"
    assert "TARGET_UNREACHABLE" in report["reason_codes"]
    assert "TOOL_EXECUTION_FAILED" in report["reason_codes"]
    assert "unreachable" in report["conclusion"].lower() or "connection" in report["conclusion"].lower()
    assert "false" not in report["conclusion"].lower()

def test_sqli_false_positive_report():
    request = VerificationRequestModel(
        finding_id="F-201",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:5003/safe-search?q=test",
        http_method="GET",
        verification_metadata={"parameter": "q"}
    )
    evidence = {
        "tool": "SQLMap",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "verification_completed": True,
        "raw_output_parsed": True,
        "vulnerability_detected": False,
        "confirmed_injections": []
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "FALSE_POSITIVE")

    assert report["verdict"] == "FALSE_POSITIVE"
    assert report["evidence_strength"] == "HIGH"
    assert "NO_CONFIRMED_SQL_INJECTION" in report["reason_codes"]
    assert "SQLMAP_SCAN_COMPLETED" in report["reason_codes"]

def test_sqli_true_positive_report():
    request = VerificationRequestModel(
        finding_id="F-202",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:5003/product?id=10",
        http_method="GET",
        verification_metadata={"parameter": "id"}
    )
    evidence = {
        "tool": "SQLMap",
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "verification_completed": True,
        "raw_output_parsed": True,
        "vulnerability_detected": True,
        "confirmed_injections": [{"parameter": "id", "place": "GET", "technique": "boolean-based blind"}]
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "TRUE_POSITIVE")

    assert report["verdict"] == "TRUE_POSITIVE"
    assert report["evidence_strength"] == "HIGH"
    assert "CONFIRMED_SQL_INJECTION_DETECTED" in report["reason_codes"]
    assert "INJECTION_VECTOR_IDENTIFIED" in report["reason_codes"]

def test_sqli_unverifiable_report():
    request = VerificationRequestModel(
        finding_id="F-203",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:9999/sqli",
        http_method="GET",
        verification_metadata={"parameter": "id"}
    )
    evidence = {
        "tool": "SQLMap",
        "execution_status": "FAILED",
        "target_reachable": False,
        "verification_completed": False,
        "raw_output_parsed": False,
        "vulnerability_detected": False,
        "failure_reason": "SQLMap REST API server unreachable"
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "UNVERIFIABLE")

    assert report["verdict"] == "UNVERIFIABLE"
    assert report["evidence_strength"] == "LOW"
    assert "TARGET_UNREACHABLE" in report["reason_codes"]

def test_unsupported_evidence_does_not_generate_false_claims():
    request = VerificationRequestModel(
        finding_id="F-301",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/test",
        http_method="GET",
        verification_metadata={}
    )
    # Minimal evidence missing completed flag
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True
    }
    report = EvidenceReportGenerator.generate_report(request, evidence, "FALSE_POSITIVE")

    assert "VERIFICATION_COMPLETED" not in report["reason_codes"]
    assert report["evidence_strength"] == "MEDIUM"

def test_llm_failure_does_not_break_report():
    explainer = ReportExplainer()
    explainer.client_available = False # Simulate client unavailable/failure

    res_dict = {
        "vulnerability_type": "XSS",
        "status": "FALSE_POSITIVE",
        "tool_used": "Dalfox",
        "reason": "No XSS found",
        "evidence": {}
    }
    report_data = {
        "verdict": "FALSE_POSITIVE",
        "evidence_strength": "HIGH",
        "summary": "Independent verification using Dalfox tested parameter 'q' and completed 181 HTTP verification requests without reproducing the reported XSS finding.",
        "conclusion": "The evidence supports a FALSE_POSITIVE classification.",
        "recommendation": "No action required.",
        "reason_codes": ["PARAMETER_TESTED", "NO_CONFIRMED_XSS"],
        "evidence_indicators": ["Dalfox completed active XSS verification and reported zero confirmed XSS findings."],
        "why_not_true_positive": ["No confirmed XSS findings were reported by Dalfox."]
    }

    explanation = explainer.explain_result(res_dict, report_data=report_data)
    assert "FALSE_POSITIVE" in explanation
    assert "Dalfox" in explanation

def test_rule_engine_verdict_cannot_be_changed():
    request = VerificationRequestModel(
        finding_id="F-401",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:5003/safe",
        http_method="GET",
        verification_metadata={"parameter": "id"}
    )
    evidence = {"execution_status": "SUCCESS", "target_reachable": True}
    verdict = "FALSE_POSITIVE"
    
    report = EvidenceReportGenerator.generate_report(request, evidence, verdict)
    assert report["verdict"] == verdict  # RuleEngine verdict strictly preserved
