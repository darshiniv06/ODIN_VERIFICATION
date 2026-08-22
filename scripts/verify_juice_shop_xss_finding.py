import sys
import json
import time
import requests
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.models.database import SessionLocal, Base, engine
from app.models.finding import FindingModel
from app.models.verification_request import VerificationRequestModel
from app.normalization.normalizer import Normalizer
from app.orchestration.verification_orchestrator import VerificationOrchestrator
from app.reporting.evidence_report_generator import EvidenceReportGenerator

def test_juice_shop_reflected_xss_finding():
    print("=" * 70)
    print(" OWASP Juice Shop Reflected XSS Finding Pipeline Audit")
    print("=" * 70)

    # 1. Construct Scanner-Style Finding for Juice Shop Reflected XSS
    raw_finding = {
        "scanner": "ZAP",
        "title": "Cross Site Scripting (Reflected)",
        "severity": "High",
        "confidence": "High",
        "cweid": 79,
        "url": "http://127.0.0.1:3000/track-result?id=12345",
        "method": "GET",
        "parameter": "id",
        "headers": {
            "Host": "127.0.0.1:3000",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        },
        "evidence": "<iframe src=javascript:alert(1)>",
        "raw_finding": {
            "alert": "Cross Site Scripting (Reflected)",
            "riskdesc": "High (High)",
            "instances": [
                {
                    "uri": "http://127.0.0.1:3000/track-result?id=12345",
                    "method": "GET",
                    "param": "id",
                    "evidence": "<iframe src=javascript:alert(1)>"
                }
            ]
        }
    }

    # 2. Database Initialization
    db = SessionLocal()
    try:
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)
    except Exception as e:
        print(f"[!] DB reset notice: {e}")

    # 3. Finding Ingestion & Normalization
    finding_model = Normalizer.normalize_finding(raw_finding, 1)
    req_model = Normalizer.create_verification_request(finding_model)

    db.add(finding_model)
    db.add(req_model)
    db.commit()
    db.refresh(finding_model)
    db.refresh(req_model)

    print("\n[1] Ingested Scanner Finding:")
    print(f"    - Finding ID: {finding_model.finding_id}")
    print(f"    - Title: {finding_model.title}")
    print(f"    - URL: {finding_model.url}")
    print(f"    - Method: {finding_model.method}")
    print(f"    - Parameter: {finding_model.parameter}")

    # 4. Pipeline Execution
    print("\n[2] Executing VerificationOrchestrator -> XssVerifier -> DalfoxAdapter -> REAL Dalfox...")
    start_t = time.time()
    result_model = VerificationOrchestrator.execute_verification(req_model, db)
    exec_dur = time.time() - start_t

    evidence = result_model.evidence or {}
    report = EvidenceReportGenerator.generate_report(
        request=req_model,
        evidence=evidence,
        verdict=result_model.status,
        scanner_name=finding_model.scanner
    )
    result_model.verification_report = report
    db.add(result_model)
    db.commit()
    db.refresh(result_model)

    # 5. Extract Verification Output
    cmd_executed = f"tools/dalfox/dalfox.exe url --url {req_model.target_url} -p id --format json --silence"

    output_details = {
        "endpoint": req_model.target_url,
        "parameter": req_model.verification_metadata.get("parameter"),
        "http_request": req_model.original_request,
        "parameter_binding_result": evidence.get("parameter_binding_valid"),
        "dalfox_command": cmd_executed,
        "real_dalfox_executed": evidence.get("execution_status") == "SUCCESS" and "mock" not in str(evidence.get("details", "")).lower(),
        "total_requests": evidence.get("total_requests"),
        "scan_duration_ms": evidence.get("scan_duration_ms"),
        "dalfox_findings": evidence.get("confirmed_findings", []),
        "standardized_evidence": evidence,
        "rule_engine_verdict": result_model.status,
        "verification_report": report
    }

    report_path = PROJECT_ROOT / "juice_shop_reflected_xss_audit_output.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(output_details, f, indent=2)

    print("\n" + "=" * 70)
    print(" VERIFICATION COMPLETE")
    print("=" * 70)
    print(f"[*] Endpoint: {output_details['endpoint']}")
    print(f"[*] Parameter: {output_details['parameter']}")
    print(f"[*] Parameter Binding Valid: {output_details['parameter_binding_result']}")
    print(f"[*] Real Dalfox Executed: {output_details['real_dalfox_executed']}")
    print(f"[*] Total HTTP Requests: {output_details['total_requests']}")
    print(f"[*] Dalfox Findings Count: {len(output_details['dalfox_findings'])}")
    print(f"[*] RuleEngine Verdict: {output_details['rule_engine_verdict']}")
    print(f"[*] Report Evidence Strength: {report['evidence_strength']}")
    print(f"\n[*] Full report dumped to {report_path}")

    db.close()
    return output_details

if __name__ == "__main__":
    test_juice_shop_reflected_xss_finding()
