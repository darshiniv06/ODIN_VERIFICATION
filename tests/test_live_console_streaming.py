import pytest
from app.streaming.live_console_manager import LiveConsoleManager, sanitize_data
from app.classification.rule_engine import RuleEngine

def test_secret_redaction():
    """Verify secrets (Authorization, Bearer tokens, passwords, cookies) are redacted for display."""
    raw_data = {
        "Authorization": "Bearer secret_jwt_token_12345",
        "Cookie": "sessionid=abc123secret; auth=1",
        "password": "supersecretpassword",
        "api_key": "sk_test_99999",
        "normal_field": "public_data"
    }

    sanitized = sanitize_data(raw_data)
    assert sanitized["Authorization"] == "Bearer [REDACTED]"
    assert sanitized["Cookie"] == "[REDACTED]"
    assert sanitized["password"] == "[REDACTED]"
    assert sanitized["api_key"] == "[REDACTED]"
    assert sanitized["normal_field"] == "public_data"

def test_live_console_manager_publish_and_history():
    """Verify LiveConsoleManager buffers history and publishes sanitized events."""
    mgr = LiveConsoleManager()
    finding_id = "F-TEST-CONSOLE-01"

    mgr.publish_event(
        finding_id=finding_id,
        tool="SQLMap",
        level="INFO",
        stage="PAYLOAD",
        message="Testing payload ' AND 1=1--",
        payload="' AND 1=1--",
        request_info={"headers": {"Authorization": "Bearer secret_token"}}
    )

    history = mgr.get_history(finding_id)
    assert len(history) >= 1
    last_event = history[-1]
    assert last_event["finding_id"] == finding_id
    assert last_event["tool"] == "SQLMap"
    assert last_event["stage"] == "PAYLOAD"
    assert last_event["payload"] == "' AND 1=1--"
    assert last_event["request"]["headers"]["Authorization"] == "Bearer [REDACTED]"

def test_rule_engine_verdict_integrity():
    """Verify RuleEngine verdict calculations remain completely untouched."""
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
