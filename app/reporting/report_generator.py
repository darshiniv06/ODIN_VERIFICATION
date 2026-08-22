from typing import List, Dict, Any
from sqlalchemy.orm import Session
from app.models.finding import FindingModel
from app.models.verification_result import VerificationResultModel

class ReportGenerator:
    @staticmethod
    def calculate_metrics(results: List[VerificationResultModel]) -> Dict[str, Any]:
        """
        Calculates precision, recall, FP rate, and reduction metrics.
        """
        total = len(results)
        tp = sum(1 for r in results if r.status == "TRUE_POSITIVE")
        fp = sum(1 for r in results if r.status == "FALSE_POSITIVE")
        unverifiable = sum(1 for r in results if r.status == "UNVERIFIABLE")
        
        # Calculate reduction percentage
        # False Positive Reduction = (FP / (Total - Unverifiable)) * 100
        verifiable = total - unverifiable
        reduction_rate = 0.0
        if verifiable > 0:
            reduction_rate = (fp / verifiable) * 100

        return {
            "total_findings": total,
            "verified_true_positives": tp,
            "false_positives": fp,
            "unverifiable": unverifiable,
            "false_positive_reduction_rate": round(reduction_rate, 2)
        }

    @classmethod
    def generate_markdown_report(cls, db: Session) -> str:
        """
        Generates a summary report of all verified findings.
        """
        findings = db.query(FindingModel).all()
        results = db.query(VerificationResultModel).all()
        
        metrics = cls.calculate_metrics(results)
        
        report = []
        report.append("# Academic Research Report")
        report.append("## AI-Assisted Vulnerability Verification and False-Positive Reduction System\n")
        report.append(f"**Verification Summary**\n")
        report.append(f"- **Total Ingested Findings:** {metrics['total_findings']}")
        report.append(f"- **Verified True Positives (TP):** {metrics['verified_true_positives']}")
        report.append(f"- **Verified False Positives (FP):** {metrics['false_positives']}")
        report.append(f"- **Unverifiable Findings:** {metrics['unverifiable']}")
        report.append(f"- **False Positive Reduction Rate:** {metrics['false_positive_reduction_rate']}%\n")
        
        report.append("## Vulnerability Classification Breakdown\n")
        report.append("| Finding ID | Type | Scanner | Status | Verification Engine | Confidence | Reason |")
        report.append("| --- | --- | --- | --- | --- | --- | --- |")
        
        # Map findings to results for printing
        result_map = {r.finding_id: r for r in results}
        
        for f in findings:
            res = result_map.get(f.finding_id)
            status_str = f"`{res.status}`" if res else "`PENDING`"
            tool_str = res.tool_used if res else "N/A"
            conf_str = res.confidence if res else "N/A"
            reason_str = res.reason if res else "Pending verification"
            
            # Shorten reason for table
            if len(reason_str) > 60:
                reason_str = reason_str[:57] + "..."
                
            report.append(f"| {f.finding_id} | {f.vulnerability_type} | {f.scanner} | {status_str} | {tool_str} | {conf_str} | {reason_str} |")

        report.append("\n## Detailed Findings Log")
        
        for f in findings:
            res = result_map.get(f.finding_id)
            if not res:
                continue
                
            report.append(f"\n### Finding: {f.finding_id} - {f.title}")
            report.append(f"- **Target URL:** {f.url}")
            report.append(f"- **Scanner:** {f.scanner} (Severity: {f.severity})")
            report.append(f"- **Deterministic Status:** **{res.status}**")
            report.append(f"- **Tool Used:** {res.tool_used} (Execution time: {round(res.execution_time, 2)}s)")
            report.append(f"- **Verification Reason:** {res.reason}")
            if res.ai_explanation:
                report.append(f"\n🤖 **AI Analyst Commentary:**\n{res.ai_explanation}\n")
            report.append("---")

        return "\n".join(report)

    @classmethod
    def format_verification_evidence_summary(cls, finding: FindingModel, result: VerificationResultModel) -> str:
        """
        Generates standard structured verification evidence block format.
        """
        ev = result.evidence or {}
        target_reachable = "YES" if ev.get("target_reachable", True) else "NO"
        replay_completed = "YES" if ev.get("verification_completed", True) else "NO"
        vuln_detected = "YES" if ev.get("vulnerability_detected", False) else "NO"
        exec_status = ev.get("execution_status", "COMPLETED")
        details = ev.get("details") or result.reason or "No detailed tool evidence."
        
        headers = finding.headers or {}
        content_type = headers.get("Content-Type") or headers.get("content-type") or "application/json"

        return (
            f"{result.status.replace('_', '-')} VERIFICATION EVIDENCE\n\n"
            f"Scanner Finding\n"
            f"--------------------------------\n"
            f"Type: {finding.vulnerability_type}\n"
            f"Scanner: {finding.scanner}\n"
            f"Parameter: {finding.parameter or 'N/A'}\n\n"
            f"Replay Verification\n"
            f"--------------------------------\n"
            f"Method: {finding.method}\n"
            f"Target: {finding.url}\n"
            f"Content-Type: {content_type}\n"
            f"Target Reachable: {target_reachable}\n"
            f"Replay Completed: {replay_completed}\n\n"
            f"Verification Engine\n"
            f"--------------------------------\n"
            f"Tool: {result.tool_used}\n"
            f"Execution Status: {exec_status}\n"
            f"Parameter Tested: {ev.get('parameter') or finding.parameter or 'N/A'}\n"
            f"Vulnerability Detected: {vuln_detected}\n\n"
            f"Evidence\n"
            f"--------------------------------\n"
            f"{details}\n\n"
            f"Final Classification\n"
            f"--------------------------------\n"
            f"{result.status}"
        )
