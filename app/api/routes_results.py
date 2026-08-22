from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session
from app.models.database import get_db
from app.models.finding import FindingModel
from app.models.verification_result import VerificationResultModel
from app.reporting.report_generator import ReportGenerator

router = APIRouter(prefix="/results", tags=["results"])

# Central list of known vulnerability classes for distribution/table stats.
# Extend here (not per-endpoint) when adding a new verifier's vuln type.
VULN_TYPES = ["SQL_INJECTION", "XSS", "CSRF", "LFI", "OPEN_REDIRECT", "CRLF_INJECTION", "OTHER"]

@router.get("")
def get_results(db: Session = Depends(get_db)):
    return db.query(VerificationResultModel).all()

@router.get("/stats")
def get_dashboard_stats(db: Session = Depends(get_db)):
    findings = db.query(FindingModel).all()
    results = db.query(VerificationResultModel).all()

    total_findings = len(findings)
    verified = sum(1 for r in results if r.status == "TRUE_POSITIVE")
    false_positives = sum(1 for r in results if r.status == "FALSE_POSITIVE")
    unverifiable = sum(1 for r in results if r.status == "UNVERIFIABLE")
    pending = total_findings - len(results)
    needs_review = sum(1 for r in results if r.needs_review)

    # Vulnerability distribution
    vuln_dist = {t: 0 for t in VULN_TYPES}
    for f in findings:
        v_type = f.vulnerability_type
        if v_type in vuln_dist:
            vuln_dist[v_type] += 1
        else:
            vuln_dist["OTHER"] += 1

    # Vulnerability-wise verification metrics for report table
    # Columns: Total, Verified, FP, Unverifiable
    types = VULN_TYPES
    table_stats = {}
    for t in types:
        table_stats[t] = {"total": 0, "verified": 0, "fp": 0, "unverifiable": 0}

    for f in findings:
        v_type = f.vulnerability_type if f.vulnerability_type in types else "OTHER"
        table_stats[v_type]["total"] += 1

    for r in results:
        v_type = r.vulnerability_type if r.vulnerability_type in types else "OTHER"
        if r.status == "TRUE_POSITIVE":
            table_stats[v_type]["verified"] += 1
        elif r.status == "FALSE_POSITIVE":
            table_stats[v_type]["fp"] += 1
        elif r.status == "UNVERIFIABLE":
            table_stats[v_type]["unverifiable"] += 1

    # False Positive Reduction percentage
    verifiable = total_findings - unverifiable
    reduction_rate = 0.0
    if verifiable > 0:
        reduction_rate = (false_positives / verifiable) * 100

    return {
        "cards": {
            "total": total_findings,
            "verified": verified,
            "false_positives": false_positives,
            "unverifiable": unverifiable,
            "pending": pending,
            "needs_review": needs_review
        },
        "distribution": {
            "sqli": vuln_dist["SQL_INJECTION"],
            "xss": vuln_dist["XSS"],
            "csrf": vuln_dist["CSRF"],
            "lfi": vuln_dist["LFI"],
            "open_redirect": vuln_dist["OPEN_REDIRECT"],
            "crlf": vuln_dist["CRLF_INJECTION"],
            "other": vuln_dist["OTHER"]
        },
        "status": {
            "tp": verified,
            "fp": false_positives,
            "unverifiable": unverifiable,
            "pending": pending
        },
        "table": table_stats,
        "reduction_rate": round(reduction_rate, 2)
    }

@router.get("/report")
def get_report_data(db: Session = Depends(get_db)):
    from datetime import datetime
    from app.models.execution_log import ExecutionLogModel
    
    findings = db.query(FindingModel).all()
    results = db.query(VerificationResultModel).all()
    logs = db.query(ExecutionLogModel).all()
    
    # Map results and logs by finding_id
    result_map = {r.finding_id: r for r in results}
    log_map = {}
    for l in logs:
        # Get latest log for this finding
        if l.finding_id not in log_map or l.timestamp > log_map[l.finding_id].timestamp:
            log_map[l.finding_id] = l
            
    total_findings = len(findings)
    tp_count = sum(1 for r in results if r.status == "TRUE_POSITIVE")
    fp_count = sum(1 for r in results if r.status == "FALSE_POSITIVE")
    unv_count = sum(1 for r in results if r.status == "UNVERIFIABLE")
    pending_count = total_findings - len(results)
    
    # Vulnerability distribution
    vuln_dist = {t: 0 for t in VULN_TYPES}
    for f in findings:
        v_type = f.vulnerability_type
        if v_type in vuln_dist:
            vuln_dist[v_type] += 1
        else:
            vuln_dist["OTHER"] += 1

    # Calculate false positive reduction rate
    verifiable = tp_count + fp_count
    reduction_rate = 0.0
    if verifiable > 0:
        reduction_rate = (fp_count / verifiable) * 100
        
    rejection_reasons = []
    for r in results:
        if r.status == "FALSE_POSITIVE" and r.reason:
            rejection_reasons.append({
                "finding_id": r.finding_id,
                "reason": r.reason
            })
            
    # Compile sources
    scanners = list(set(f.scanner for f in findings)) if findings else ["N/A"]
    
    # Generate timestamp-based report ID
    report_id = f"REP-{datetime.utcnow().strftime('%Y%m%d')}-{abs(hash(str(total_findings))) % 10000:04d}"
    
    # Generate dynamic conclusion
    if total_findings == 0:
        conclusion = "No findings have been uploaded or processed yet. The verification report is empty."
    else:
        conclusion = (
            f"The verification assessment concluded with a total of {total_findings} findings analyzed. "
            f"Of these, {tp_count} were verified as genuine security vulnerabilities (True Positives) requiring immediate remediation. "
            f"A total of {fp_count} findings were verified as false alarms (False Positives) and filtered out, representing a "
            f"False Positive Reduction Rate of {round(reduction_rate, 2)}%. Additionally, {unv_count} findings were classified as Unverifiable "
            f"due to environmental timeouts or execution limits."
        )
        
    findings_data = []
    for f in findings:
        res = result_map.get(f.finding_id)
        log = log_map.get(f.finding_id)
        
        findings_data.append({
            "finding_id": f.finding_id,
            "title": f.title,
            "vulnerability_type": f.vulnerability_type,
            "severity": f.severity,
            "scanner": f.scanner,
            "url": f.url,
            "method": f.method,
            "parameter": f.parameter or "",
            "scanner_evidence": f.evidence or "",
            "verification": {
                "status": res.status if res else "PENDING",
                "verifier": res.verifier if res else "N/A",
                "tool_used": res.tool_used if res else "N/A",
                "confidence": res.confidence if res else "N/A",
                "reason": res.reason if res else "Pending verification",
                "evidence": res.evidence if res else None,
                "request_summary": res.request_summary if res else "",
                "response_summary": res.response_summary if res else "",
                "execution_time": res.execution_time if res else 0.0,
                "errors": res.errors if res else None,
                "raw_tool_result": res.raw_tool_result if res else None,
                "ai_explanation": res.ai_explanation if res else ""
            },
            "execution": {
                "status": log.status if log else "PENDING",
                "error": log.error if log else None,
                "execution_time": log.execution_time if log else 0.0,
                "timestamp": log.timestamp.isoformat() if log else None
            }
        })
        
    return {
        "report_id": report_id,
        "generated_at": datetime.utcnow().isoformat(),
        "scanners": scanners,
        "conclusion": conclusion,
        "statistics": {
            "total_findings": total_findings,
            "verified_tp": tp_count,
            "false_positives": fp_count,
            "unverifiable": unv_count,
            "pending": pending_count,
            "reduction_rate": round(reduction_rate, 2),
            "rejection_reasons": rejection_reasons,
            "distribution": {
                "sqli": vuln_dist["SQL_INJECTION"],
                "xss": vuln_dist["XSS"],
                "csrf": vuln_dist["CSRF"],
                "lfi": vuln_dist["LFI"],
                "open_redirect": vuln_dist["OPEN_REDIRECT"],
                "crlf": vuln_dist["CRLF_INJECTION"],
                "other": vuln_dist["OTHER"]
            }
        },
        "findings": findings_data
    }

@router.get("/report/markdown")
def get_markdown_report(db: Session = Depends(get_db)):
    report_md = ReportGenerator.generate_markdown_report(db)
    return Response(content=report_md, media_type="text/markdown")

@router.get("/precision-recall")
def get_precision_recall_report():
    """
    Serves the most recently generated precision/recall report (spec §11
    item 10 -- "Precision/Recall Story" slide + raw-vs-verified dashboard
    comparison against a labeled dataset). Generate/refresh it with:
        python scripts/precision_recall.py
    which scores app/... against tests/fixtures/labeled_findings.json (or
    a real DVWA/Juice Shop/WebGoat dataset passed via --dataset) and writes
    precision_recall_report.json at the project root.
    """
    import json
    from app.config import PROJECT_ROOT

    report_path = PROJECT_ROOT / "precision_recall_report.json"
    if not report_path.exists():
        raise HTTPException(
            status_code=404,
            detail=(
                "No precision/recall report has been generated yet. Run "
                "'python scripts/precision_recall.py' from the project root, "
                "then reload this endpoint."
            ),
        )
    with report_path.open("r", encoding="utf-8") as f:
        return json.load(f)

@router.get("/scorecard")
def get_scanner_scorecard(db: Session = Depends(get_db)):
    """
    Hackathon novelty #2 -- scanner scorecard: false-positive rate broken
    down per originating scanner (Burp/ZAP) AND per verifier tool
    (SQLMap/Dalfox/Wapiti/Loxs). Answers "which scanner cries wolf the
    most?" and "which verifier tool is doing the actual work?" from data
    already collected by every verification run -- no extra scans needed.
    """
    findings = db.query(FindingModel).all()
    results = db.query(VerificationResultModel).all()
    result_map = {r.finding_id: r for r in results}

    def _blank():
        return {"total": 0, "verified": 0, "true_positive": 0, "false_positive": 0, "unverifiable": 0}

    by_scanner = {}
    by_tool = {}
    by_scanner_and_type = {}

    for f in findings:
        res = result_map.get(f.finding_id)
        scanner = f.scanner or "Unknown"
        by_scanner.setdefault(scanner, _blank())
        by_scanner[scanner]["total"] += 1

        key = (scanner, f.vulnerability_type or "OTHER")
        by_scanner_and_type.setdefault(key, _blank())
        by_scanner_and_type[key]["total"] += 1

        if not res:
            continue

        tool = res.tool_used or "Unknown"
        by_tool.setdefault(tool, _blank())
        by_tool[tool]["total"] += 1

        if res.status == "TRUE_POSITIVE":
            by_scanner[scanner]["true_positive"] += 1
            by_scanner[scanner]["verified"] += 1
            by_tool[tool]["true_positive"] += 1
            by_tool[tool]["verified"] += 1
            by_scanner_and_type[key]["true_positive"] += 1
            by_scanner_and_type[key]["verified"] += 1
        elif res.status == "FALSE_POSITIVE":
            by_scanner[scanner]["false_positive"] += 1
            by_scanner[scanner]["verified"] += 1
            by_tool[tool]["false_positive"] += 1
            by_tool[tool]["verified"] += 1
            by_scanner_and_type[key]["false_positive"] += 1
            by_scanner_and_type[key]["verified"] += 1
        elif res.status == "UNVERIFIABLE":
            by_scanner[scanner]["unverifiable"] += 1
            by_tool[tool]["unverifiable"] += 1
            by_scanner_and_type[key]["unverifiable"] += 1

    def _add_rate(bucket: dict) -> dict:
        out = {}
        for k, v in bucket.items():
            fp_rate = round((v["false_positive"] / v["verified"]) * 100, 2) if v["verified"] > 0 else None
            out[k] = {**v, "false_positive_rate": fp_rate}
        return out

    scanner_scorecard = _add_rate(by_scanner)
    tool_scorecard = _add_rate(by_tool)
    scanner_by_type = [
        {"scanner": k[0], "vulnerability_type": k[1], **v, "false_positive_rate": (
            round((v["false_positive"] / v["verified"]) * 100, 2) if v["verified"] > 0 else None
        )}
        for k, v in by_scanner_and_type.items()
    ]

    return {
        "by_scanner": scanner_scorecard,
        "by_verifier_tool": tool_scorecard,
        "by_scanner_and_vulnerability_type": scanner_by_type,
    }

@router.get("/{finding_id}")
def get_result_detail(finding_id: str, db: Session = Depends(get_db)):
    result = db.query(VerificationResultModel).filter(VerificationResultModel.finding_id == finding_id).first()
    if not result:
        raise HTTPException(status_code=404, detail=f"No verification result found for finding {finding_id}")
    return result
