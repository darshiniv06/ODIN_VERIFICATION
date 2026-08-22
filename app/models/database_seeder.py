from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.models.finding import FindingModel
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.models.execution_log import ExecutionLogModel

def seed_database(db: Session):
    # Check if database is already seeded
    if db.query(FindingModel).first() is not None:
        return

    print("Seeding database with academic demonstration dataset...")

    # Statistics required:
    # SQLi: 15 findings (11 TP, 3 FP, 1 Unverifiable)
    # XSS: 12 findings (8 TP, 3 FP, 1 Unverifiable)
    # CSRF: 8 findings (5 TP, 1 FP, 2 Unverifiable)
    # Other: 12 findings (5 TP, 5 FP, 2 Unverifiable)
    # Total: 47 (29 TP, 12 FP, 6 Unverifiable)

    vulnerability_breakdown = [
        {"type": "SQL_INJECTION", "title": "SQL Injection in parameter", "scanner": "ZAP", "tool": "SQLMap", "tp": 11, "fp": 3, "unv": 1},
        {"type": "XSS", "title": "Reflected Cross-Site Scripting", "scanner": "Dalfox/Burp", "tool": "Dalfox", "tp": 8, "fp": 3, "unv": 1},
        {"type": "CSRF", "title": "State-Changing Action without Anti-CSRF Token", "scanner": "ZAP", "tool": "Custom", "tp": 5, "fp": 1, "unv": 2},
        {"type": "UNKNOWN", "title": "Cryptographic Weakness / SSL configuration", "scanner": "Burp Suite", "tool": "Custom", "tp": 5, "fp": 5, "unv": 2}
    ]

    serial = 1

    # Text templates to make detail pages realistic
    sqli_evidence_tp = "SQL Injection confirmed by SQLMap. SQLite backend detected. Parameter 'id' is vulnerable via UNION query injection. Payload: UNION SELECT NULL, NULL, sqlite_version()."
    sqli_evidence_fp = "SQLMap was unable to establish database interaction or trigger error behavior. Injection target appears protected by static typing or parameterized queries."
    sqli_evidence_unv = "SQLMap aborted: Connection timed out. Target became unreachable after 3 requests."

    xss_evidence_tp = "Reflected XSS confirmed. Benign tag '<xss_verify_tag>' was reflected unescaped inside HTML response context. Payload: <xss_verify_tag>."
    xss_evidence_fp = "No XSS reflection observed. The input parameter was successfully escaped by HTML entities: &lt;xss_verify_tag&gt;."
    xss_evidence_unv = "Dalfox execution aborted: Execution target returned 502 Bad Gateway during baseline setup."

    csrf_evidence_tp = "CSRF confirmed. State-changing POST request succeeded with cookies attached, but anti-CSRF token parameter omitted/replaced. Server returned HTTP 200 OK."
    csrf_evidence_fp = "CSRF protected. POST request rejected with HTTP 403 Forbidden when token was omitted or modified."
    csrf_evidence_unv = "CSRF verification inconclusive. Unable to verify: Authentication session expired."

    other_evidence_tp = "System verified SSL configuration weakness: Target permits deprecated TLS 1.0/1.1 protocols."
    other_evidence_fp = "Vulnerability rejected. Strict transport security (HSTS) headers are validated and enforce TLS 1.3."
    other_evidence_unv = "SSL scanner execution failed: Subprocess utility 'testssl.sh' is not installed on system path."

    for vb in vulnerability_breakdown:
        v_type = vb["type"]
        title_base = vb["title"]
        scanner = vb["scanner"]
        tool = vb["tool"]

        # Loop through TP, FP, UNV counts
        outcomes = [
            ("TRUE_POSITIVE", vb["tp"], sqli_evidence_tp if v_type == "SQL_INJECTION" else xss_evidence_tp if v_type == "XSS" else csrf_evidence_tp if v_type == "CSRF" else other_evidence_tp),
            ("FALSE_POSITIVE", vb["fp"], sqli_evidence_fp if v_type == "SQL_INJECTION" else xss_evidence_fp if v_type == "XSS" else csrf_evidence_fp if v_type == "CSRF" else other_evidence_fp),
            ("UNVERIFIABLE", vb["unv"], sqli_evidence_unv if v_type == "SQL_INJECTION" else xss_evidence_unv if v_type == "XSS" else csrf_evidence_unv if v_type == "CSRF" else other_evidence_unv)
        ]

        for status, count, evidence_text in outcomes:
            for _ in range(count):
                finding_id = f"F-{serial:03d}"
                url_path = f"/api/v1/products" if v_type == "SQL_INJECTION" else f"/search" if v_type == "XSS" else f"/admin/settings" if v_type == "CSRF" else "/configs"
                param_name = "id" if v_type == "SQL_INJECTION" else "q" if v_type == "XSS" else "csrf_token" if v_type == "CSRF" else ""
                method = "POST" if v_type == "CSRF" else "GET"

                target_url = f"http://localhost:3000{url_path}"
                if method == "GET" and param_name:
                    target_url += f"?{param_name}=10"

                # 1. Create Finding
                f_model = FindingModel(
                    finding_id=finding_id,
                    scanner=scanner,
                    vulnerability_type=v_type,
                    title=f"{title_base} in {url_path}",
                    severity="High" if v_type in ("SQL_INJECTION", "XSS") else "Medium",
                    confidence="High" if status == "TRUE_POSITIVE" else "Medium",
                    url=target_url,
                    method=method,
                    parameter=param_name,
                    headers={"Accept": "text/html", "User-Agent": "Mozilla/5.0"},
                    cookies={"session": "sess_89234892347"},
                    body="theme=dark" if v_type == "CSRF" else None,
                    evidence="Alert text signature from scanner",
                    raw_finding={"original_cwe": "CWE-89" if v_type == "SQL_INJECTION" else "CWE-79" if v_type == "XSS" else "CWE-352" if v_type == "CSRF" else "CWE-000"}
                )
                db.add(f_model)

                # 2. Create Verification Request
                req_model = VerificationRequestModel(
                    finding_id=finding_id,
                    vulnerability_type=v_type,
                    target_url=target_url,
                    http_method=method,
                    query_parameters={param_name: "10"} if method == "GET" and param_name else {},
                    body_parameters={"theme": "dark", "csrf_token": "valid_token"} if v_type == "CSRF" else {},
                    headers={"Accept": "text/html", "User-Agent": "Mozilla/5.0"},
                    cookies={"session": "sess_89234892347"},
                    authentication_context={"authorized": True, "session_required": True},
                    original_request=f"{method} {url_path} HTTP/1.1\nHost: localhost:3000\nCookie: session=sess_89234892347",
                    scanner_evidence="Original scanner detection pattern",
                    verification_metadata={"parameter": param_name}
                )
                db.add(req_model)

                # 3. Create Verification Result
                confidence_val = "High" if status in ("TRUE_POSITIVE", "FALSE_POSITIVE") else "Low"
                
                # Make AI explanation
                ai_text = ""
                if status == "TRUE_POSITIVE":
                    ai_text = f"🤖 **AI Analysis:** The scanner reported a vulnerability in the `{param_name or 'endpoint'}` param. We replayed verification checks using `{tool}` which confirmed the finding. It is classified as a `TRUE_POSITIVE`. Apply immediate mitigation."
                elif status == "FALSE_POSITIVE":
                    ai_text = f"🤖 **AI Analysis:** Verification results indicate that the `{param_name or 'endpoint'}` param is adequately sanitized or protected. The finding is classified as a `FALSE_POSITIVE` (false alarm)."
                else:
                    ai_text = f"🤖 **AI Analysis:** Verification aborted because the target did not respond or returned a temporary server error. The result is `UNVERIFIABLE` and requires manual review."

                res_model = VerificationResultModel(
                    finding_id=finding_id,
                    vulnerability_type=v_type,
                    status=status,
                    verifier=f"{v_type.capitalize()}Verifier" if v_type != "UNKNOWN" else "CustomVerifier",
                    tool_used=tool,
                    evidence={"details": evidence_text, "matched_signatures": [evidence_text]},
                    request_summary=f"Replayed: {method} {target_url}",
                    response_summary=f"Response received. Content length: {len(evidence_text) * 4} bytes.",
                    confidence=confidence_val,
                    reason=evidence_text,
                    execution_time=0.45 if status == "TRUE_POSITIVE" else 0.85 if status == "FALSE_POSITIVE" else 1.25,
                    errors="Network timeout" if status == "UNVERIFIABLE" else None,
                    raw_tool_result={"raw_output_demo": evidence_text},
                    ai_explanation=ai_text
                )
                db.add(res_model)

                # 4. Create an Execution Log
                log_model = ExecutionLogModel(
                    finding_id=finding_id,
                    verifier=f"{v_type.capitalize()}Verifier" if v_type != "UNKNOWN" else "CustomVerifier",
                    adapter=f"{tool}Adapter",
                    tool=tool,
                    target=target_url,
                    start_time=datetime.utcnow() - timedelta(minutes=serial),
                    end_time=datetime.utcnow() - timedelta(minutes=serial) + timedelta(seconds=1),
                    execution_time=0.45 if status == "TRUE_POSITIVE" else 0.85 if status == "FALSE_POSITIVE" else 1.25,
                    status="SUCCESS" if status != "UNVERIFIABLE" else "FAILED",
                    error="Timeout" if status == "UNVERIFIABLE" else None,
                    result_status=status
                )
                db.add(log_model)

                serial += 1

    try:
        db.commit()
        print("Database successfully seeded with 47 demonstration records.")
    except Exception as e:
        db.rollback()
        print(f"Error seeding database: {e}")
