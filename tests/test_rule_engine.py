import pytest
from app.classification.rule_engine import RuleEngine

# 1. SQLi Unit Tests
def test_sqli_tp():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": True,
        "confirmed_injections": [{"parameter": "id", "injection_type": "boolean-based"}]
    }
    assert RuleEngine.classify_sqli(evidence) == "TRUE_POSITIVE"

def test_sqli_fp_full():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "confirmed_injections": [],
        "profile": "FULL"
    }
    assert RuleEngine.classify_sqli(evidence) == "FALSE_POSITIVE"

def test_sqli_lite_inconclusive():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "confirmed_injections": [],
        "profile": "LITE"
    }
    assert RuleEngine.classify_sqli(evidence) == "LITE_INCONCLUSIVE"

def test_sqli_unverifiable():
    evidence = {
        "execution_status": "FAILED",
        "target_reachable": False,
        "raw_output_parsed": False,
        "verification_completed": False,
        "confirmed_injections": []
    }
    assert RuleEngine.classify_sqli(evidence) == "UNVERIFIABLE"

# 2. XSS Unit Tests
def test_xss_tp():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": True,
        "confirmed_findings": [{"parameter": "q", "vector": "Reflected XSS"}]
    }
    assert RuleEngine.classify_xss(evidence) == "TRUE_POSITIVE"

def test_xss_fp():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "verification_completed": True,
        "vulnerability_detected": False,
        "confirmed_findings": []
    }
    assert RuleEngine.classify_xss(evidence) == "FALSE_POSITIVE"

def test_xss_unverifiable():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": False,
        "verification_completed": True,
        "confirmed_findings": []
    }
    assert RuleEngine.classify_xss(evidence) == "UNVERIFIABLE"

# 3. CSRF Unit Tests
def test_csrf_tp():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "state_changing_indicated": True,
        "session_context_available": True,
        "requires_authentication": True,
        "baseline_action_success": True,
        "omitted_token_action_success": True,
        "modified_token_action_success": False
    }
    assert RuleEngine.classify_csrf(evidence) == "TRUE_POSITIVE"

def test_csrf_fp():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "state_changing_indicated": True,
        "session_context_available": True,
        "requires_authentication": True,
        "baseline_action_success": True,
        "omitted_token_action_success": False,
        "modified_token_action_success": False
    }
    assert RuleEngine.classify_csrf(evidence) == "FALSE_POSITIVE"

def test_csrf_unverifiable():
    evidence = {
        "execution_status": "SUCCESS",
        "target_reachable": True,
        "raw_output_parsed": True,
        "state_changing_indicated": True,
        "session_context_available": False,
        "requires_authentication": True,
        "baseline_action_success": False,
        "omitted_token_action_success": None,
        "modified_token_action_success": None
    }
    assert RuleEngine.classify_csrf(evidence) == "UNVERIFIABLE"
