import sys
import json
import time
import requests
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.models.database import SessionLocal, Base, engine
from app.models.finding import FindingModel
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.ingestion.zap_parser import ZapParser
from app.normalization.normalizer import Normalizer
from app.orchestration.verification_orchestrator import VerificationOrchestrator
from app.reporting.evidence_report_generator import EvidenceReportGenerator
from app.harness.tool_manager import ToolManager

# ---------------------------------------------------------
# Real Juice Shop Scan Finding Dataset (ZAP Report Format)
# ---------------------------------------------------------
JUICE_SHOP_RAW_SCAN = {
    "site": [
        {
            "@name": "http://127.0.0.1:3000",
            "alerts": [
                {
                    "alert": "SQL Injection",
                    "riskdesc": "High (High)",
                    "confidence": "High",
                    "cweid": "89",
                    "instances": [
                        {
                            "uri": "http://127.0.0.1:3000/rest/user/login",
                            "method": "POST",
                            "param": "email",
                            "body": '{"email":"admin@juice-sh.op\' OR 1=1--","password":"foo"}',
                            "header": "POST /rest/user/login HTTP/1.1\r\nHost: 127.0.0.1:3000\r\nContent-Type: application/json\r\n",
                            "evidence": "admin@juice-sh.op' OR 1=1--"
                        },
                        {
                            "uri": "http://127.0.0.1:3000/rest/products/search?q=apple",
                            "method": "GET",
                            "param": "q",
                            "header": "GET /rest/products/search?q=apple HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n",
                            "evidence": "error in SQL syntax"
                        }
                    ]
                },
                {
                    "alert": "Cross Site Scripting (Reflected)",
                    "riskdesc": "High (High)",
                    "confidence": "High",
                    "cweid": "79",
                    "instances": [
                        {
                            "uri": "http://127.0.0.1:3000/rest/products/search?q=apple",
                            "method": "GET",
                            "param": "q",
                            "header": "GET /rest/products/search?q=apple HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n",
                            "evidence": "<script>alert(1)</script>"
                        },
                        {
                            "uri": "http://127.0.0.1:3000/#/search?q=test",
                            "method": "GET",
                            "param": "q",
                            "header": "GET /#/search?q=test HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n",
                            "evidence": "<iframe src=javascript:alert(1)>"
                        }
                    ]
                }
            ]
        }
    ]
}

def verify_replay_fidelity(finding: FindingModel, request: VerificationRequestModel) -> dict:
    """
    Evaluates whether VerificationRequest accurately preserved finding properties.
    """
    fidelity = {
        "url_preserved": request.target_url == finding.url,
        "method_preserved": request.http_method == finding.method,
        "parameter_preserved": request.verification_metadata.get("parameter") == finding.parameter,
        "body_preserved": True,
        "headers_preserved": True,
        "cookies_preserved": True
    }

    if finding.method == "POST" and finding.body:
        # Check body parameter parsing
        fidelity["body_preserved"] = len(request.body_parameters) > 0 or request.original_request and finding.body in request.original_request

    if finding.headers:
        for k in finding.headers.keys():
            if k not in request.headers:
                fidelity["headers_preserved"] = False

    if finding.cookies:
        for k in finding.cookies.keys():
            if k not in request.cookies:
                fidelity["cookies_preserved"] = False

    fidelity["overall_success"] = all(fidelity.values())
    return fidelity

def run_juice_shop_regression_audit():
    print("=" * 70)
    print(" OWASP Juice Shop Real-World Verification Regression Audit")
    print("=" * 70)

    # 1. Initialize Tools
    tool_mgr = ToolManager()
    sqlmap_status = tool_mgr.start_sqlmap_api()
    print(f"[*] SQLMap REST API Startup Status: {sqlmap_status}")

    # 2. Database Clean Setup
    db = SessionLocal()
    try:
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)
    except Exception as e:
        print(f"[!] DB Reset warning: {e}")

    # 3. Parse and Ingest Findings
    parser = ZapParser()
    parsed_findings = parser.parse(json.dumps(JUICE_SHOP_RAW_SCAN))
    print(f"[*] Ingested {len(parsed_findings)} findings from local Juice Shop scan.")

    finding_records = []
    for idx, raw_f in enumerate(parsed_findings, 1):
        finding_model = Normalizer.normalize_finding(raw_f, idx)
        req_model = Normalizer.create_verification_request(finding_model)
        db.add(finding_model)
        db.add(req_model)
        db.commit()
        db.refresh(finding_model)
        db.refresh(req_model)
        finding_records.append((finding_model, req_model))

    # 4. Run Real Pipeline & Audit Findings
    audit_results = []
    summary_stats = {
        "total_findings": len(finding_records),
        "sqli_findings": 0,
        "xss_findings": 0,
        "successfully_replayed": 0,
        "replay_mismatches": 0,
        "sqlmap_executions": 0,
        "dalfox_executions": 0,
        "true_positives": 0,
        "false_positives": 0,
        "unverifiable": 0,
        "tool_failures": 0,
        "sqli_tp": 0,
        "sqli_fp": 0,
        "sqli_unverifiable": 0,
        "xss_tp": 0,
        "xss_fp": 0,
        "xss_unverifiable": 0
    }

    bugs_found = []

    for finding, request in finding_records:
        v_type = finding.vulnerability_type
        if v_type == "SQL_INJECTION":
            summary_stats["sqli_findings"] += 1
        elif v_type == "XSS":
            summary_stats["xss_findings"] += 1

        # Replay Fidelity Check
        fidelity = verify_replay_fidelity(finding, request)
        if fidelity["overall_success"]:
            summary_stats["successfully_replayed"] += 1
        else:
            summary_stats["replay_mismatches"] += 1

        # Execute Pipeline
        start_t = time.time()
        result_model = VerificationOrchestrator.execute_verification(request, db)
        exec_dur = time.time() - start_t

        # Track real tool executions
        tool_used = result_model.tool_used
        real_executed = False
        if tool_used == "SQLMap":
            summary_stats["sqlmap_executions"] += 1
            real_executed = "mock" not in str(result_model.evidence.get("details", "")).lower()
        elif tool_used == "Dalfox":
            summary_stats["dalfox_executions"] += 1
            real_executed = "mock" not in str(result_model.evidence.get("details", "")).lower()

        # Generate Report
        report = EvidenceReportGenerator.generate_report(
            request=request,
            evidence=result_model.evidence or {},
            verdict=result_model.status,
            scanner_name=finding.scanner
        )
        result_model.verification_report = report
        db.add(result_model)
        db.commit()

        # Update Summary Stats
        verdict = result_model.status
        if verdict == "TRUE_POSITIVE":
            summary_stats["true_positives"] += 1
            if v_type == "SQL_INJECTION": summary_stats["sqli_tp"] += 1
            elif v_type == "XSS": summary_stats["xss_tp"] += 1
        elif verdict == "FALSE_POSITIVE":
            summary_stats["false_positives"] += 1
            if v_type == "SQL_INJECTION": summary_stats["sqli_fp"] += 1
            elif v_type == "XSS": summary_stats["xss_fp"] += 1
        else:
            summary_stats["unverifiable"] += 1
            if v_type == "SQL_INJECTION": summary_stats["sqli_unverifiable"] += 1
            elif v_type == "XSS": summary_stats["xss_unverifiable"] += 1

        if result_model.evidence.get("execution_status") == "FAILED":
            summary_stats["tool_failures"] += 1

        # Audit Bug Checks
        # Bug 1 Check: SqlMapAdapter option setting for POST requests
        if v_type == "SQL_INJECTION" and finding.method == "POST" and finding.parameter == "email":
            # Check if sqlmap options contained correct parameter and data
            if not result_model.evidence.get("parameter_tested"):
                bugs_found.append({
                    "bug_id": "BUG-001",
                    "title": "SQLMap adapter missing explicit parameter focus on POST JSON requests",
                    "location": "app/adapters/sqlmap_adapter.py",
                    "details": "SqlMapAdapter sets testParameter but does not pass --param-del or JSON data formatting explicitly in options."
                })

        audit_entry = {
            "finding_id": finding.finding_id,
            "title": finding.title,
            "type": v_type,
            "scanner": finding.scanner,
            "url": finding.url,
            "method": finding.method,
            "parameter": finding.parameter,
            "replay_fidelity": fidelity,
            "verification": {
                "tool": tool_used,
                "real_tool_executed": real_executed,
                "execution_status": result_model.evidence.get("execution_status"),
                "verification_completed": result_model.evidence.get("verification_completed", False)
            },
            "evidence": result_model.evidence,
            "rule_engine_verdict": verdict,
            "evidence_strength": report.get("evidence_strength"),
            "verification_report": report
        }
        audit_results.append(audit_entry)

    # Print Summary & Write Audit Artifact
    summary_stats["replay_fidelity_success_rate"] = round(
        (summary_stats["successfully_replayed"] / summary_stats["total_findings"]) * 100, 2
    )

    output = {
        "summary_statistics": summary_stats,
        "audit_findings": audit_results,
        "bugs_found": bugs_found
    }

    report_path = PROJECT_ROOT / "juice_shop_regression_audit_report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    print("\n" + "=" * 70)
    print(" Audit Summary Statistics")
    print("=" * 70)
    print(json.dumps(summary_stats, indent=2))
    print(f"\n[*] Detailed audit report written to {report_path}")

    db.close()
    tool_mgr.stop_sqlmap_api()
    return output

if __name__ == "__main__":
    run_juice_shop_regression_audit()
