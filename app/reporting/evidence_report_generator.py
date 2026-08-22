from typing import Dict, Any, List, Optional
from app.models.verification_request import VerificationRequestModel

# Hackathon novelty #5 -- OWASP/CWE auto-tagging: a static lookup table, no
# LLM involved (deterministic, spec §2 "Tools verify -> Rule engine decides
# -> LLM explains" -- tagging is neither verification nor explanation, it's
# plain reference data). Keyed by this project's internal vulnerability_type
# taxonomy (app/normalization/normalizer.py::determine_vulnerability_type).
OWASP_CWE_MAP: Dict[str, Dict[str, Any]] = {
    "SQL_INJECTION": {
        "cwe": ["CWE-89"],
        "cwe_names": ["Improper Neutralization of Special Elements used in an SQL Command"],
        "owasp_top10_2021": "A03:2021 - Injection",
    },
    "XSS": {
        "cwe": ["CWE-79"],
        "cwe_names": ["Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"],
        "owasp_top10_2021": "A03:2021 - Injection",
    },
    "CSRF": {
        "cwe": ["CWE-352"],
        "cwe_names": ["Cross-Site Request Forgery (CSRF)"],
        "owasp_top10_2021": "A01:2021 - Broken Access Control",
    },
    "LFI": {
        "cwe": ["CWE-22", "CWE-98"],
        "cwe_names": [
            "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
            "Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')",
        ],
        "owasp_top10_2021": "A01:2021 - Broken Access Control",
    },
    "OPEN_REDIRECT": {
        "cwe": ["CWE-601"],
        "cwe_names": ["URL Redirection to Untrusted Site ('Open Redirect')"],
        "owasp_top10_2021": "A01:2021 - Broken Access Control",
    },
    "CRLF_INJECTION": {
        "cwe": ["CWE-93"],
        "cwe_names": ["Improper Neutralization of CRLF Sequences ('CRLF Injection')"],
        "owasp_top10_2021": "A03:2021 - Injection",
    },
}

_DEFAULT_OWASP_CWE_TAG = {"cwe": [], "cwe_names": [], "owasp_top10_2021": "Uncategorized"}


class EvidenceReportGenerator:
    """
    Centralized Evidence-Based Verification Report Generator.
    Consumes standardized evidence, original finding details, and the authoritative RuleEngine verdict
    to produce structured explanations, reason codes, evidence strength ratings, and recommendations.
    
    This component is purely deterministic, side-effect free, and performs NO network calls, NO tool executions,
    and CANNOT override the RuleEngine verdict.
    """

    @classmethod
    def generate_report(
        cls,
        request: VerificationRequestModel,
        evidence: Dict[str, Any],
        verdict: str,
        scanner_name: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Generates a comprehensive structured report dictionary.
        """
        evidence = evidence or {}
        vulnerability_type = request.vulnerability_type
        parameter = (
            request.verification_metadata.get("parameter") 
            if isinstance(request.verification_metadata, dict) 
            else None
        ) or "unspecified"
        tool_used = evidence.get("tool") or ("SQLMap" if vulnerability_type == "SQL_INJECTION" else "Dalfox" if vulnerability_type == "XSS" else "HttpClient")

        # 1. Determine Evidence Strength
        evidence_strength = cls.evaluate_evidence_strength(evidence, verdict)

        # 2. Extract Reason Codes
        reason_codes = cls.extract_reason_codes(request, evidence, verdict)

        # 3. Build Evidence Indicators List
        evidence_indicators = cls.build_evidence_indicators(evidence, verdict, vulnerability_type)

        # 4. Build "Why Not True Positive / Counterpart" Reasons
        why_not_reasons = cls.build_why_not_reasons(evidence, verdict, vulnerability_type)

        # 5. Build Natural Language Summaries and Conclusions
        summary = cls.build_summary(request, tool_used, verdict, vulnerability_type, parameter, evidence=evidence)
        conclusion = cls.build_conclusion(evidence, verdict, vulnerability_type, parameter, tool_used)
        recommendation = cls.build_recommendation(verdict, vulnerability_type, parameter)

        # 6. Construct Structured Report Schema
        report = {
            "verdict": verdict,
            "evidence_strength": evidence_strength,
            "summary": summary,
            "original_finding": {
                "type": vulnerability_type,
                "url": request.target_url,
                "method": request.http_method,
                "parameter": parameter,
                "scanner": scanner_name or "Ingested Scanner"
            },
            "verification": {
                "tool": tool_used,
                "execution_status": evidence.get("execution_status", "UNKNOWN"),
                "target_reachable": evidence.get("target_reachable", False),
                "verification_completed": evidence.get("verification_completed", False),
                "raw_output_parsed": evidence.get("raw_output_parsed", True)
            },
            "replay": {
                "url": request.target_url,
                "method": request.http_method,
                "parameter": parameter
            },
            "evidence": evidence,
            "evidence_indicators": evidence_indicators,
            "reason_codes": reason_codes,
            "why_not_true_positive": why_not_reasons if verdict != "TRUE_POSITIVE" else [],
            "conclusion": conclusion,
            "recommendation": recommendation,
            "owasp_cwe_tags": cls.get_owasp_cwe_tags(vulnerability_type)
        }

        return report

    @classmethod
    def get_owasp_cwe_tags(cls, vulnerability_type: str) -> Dict[str, Any]:
        """Static OWASP Top 10 (2021) / CWE lookup -- no LLM call, no network
        access, purely a dict lookup keyed by our internal taxonomy."""
        return OWASP_CWE_MAP.get(vulnerability_type, _DEFAULT_OWASP_CWE_TAG)

    @classmethod
    def evaluate_evidence_strength(cls, evidence: Dict[str, Any], verdict: str) -> str:
        """
        Evaluates evidence quality and completeness independently of the verdict.
        Returns: HIGH, MEDIUM, or LOW.
        """
        if verdict == "UNVERIFIABLE":
            return "LOW"

        exec_status = evidence.get("execution_status") == "SUCCESS"
        reachable = evidence.get("target_reachable", False) is True
        completed = evidence.get("verification_completed", False) is True
        parsed = evidence.get("raw_output_parsed", True) is True

        if exec_status and reachable and completed and parsed:
            return "HIGH"
        elif exec_status and reachable:
            return "MEDIUM"
        else:
            return "LOW"

    @classmethod
    def extract_reason_codes(cls, request: VerificationRequestModel, evidence: Dict[str, Any], verdict: str) -> List[str]:
        """
        Extracts supported, deterministic reason codes based strictly on evidence flags.
        """
        codes = []
        vuln_type = request.vulnerability_type
        exec_status = evidence.get("execution_status")
        reachable = evidence.get("target_reachable", False)
        completed = evidence.get("verification_completed", False)
        parsed = evidence.get("raw_output_parsed", True)
        param = request.verification_metadata.get("parameter") if isinstance(request.verification_metadata, dict) else None

        if param:
            codes.append("PARAMETER_TESTED")
        if reachable:
            codes.append("TARGET_REACHABLE")
        if completed:
            codes.append("VERIFICATION_COMPLETED")
        if parsed:
            codes.append("RAW_OUTPUT_PARSED")

        if vuln_type == "SQL_INJECTION":
            codes.append("SQLMAP_SCAN_COMPLETED")
            injections = evidence.get("confirmed_injections") or evidence.get("injections") or []
            if verdict == "TRUE_POSITIVE" and len(injections) > 0:
                codes.append("CONFIRMED_SQL_INJECTION_DETECTED")
                codes.append("INJECTION_VECTOR_IDENTIFIED")
            elif verdict == "FALSE_POSITIVE":
                codes.append("NO_CONFIRMED_SQL_INJECTION")

        elif vuln_type == "XSS":
            codes.append("DALFOX_SCAN_COMPLETED")
            findings = evidence.get("confirmed_findings") or evidence.get("findings") or []
            if verdict == "TRUE_POSITIVE" and len(findings) > 0:
                codes.append("CONFIRMED_XSS_DETECTED")
                codes.append("EXECUTABLE_REFLECTION_OBSERVED")
            elif verdict == "FALSE_POSITIVE":
                codes.append("NO_CONFIRMED_XSS")

        elif vuln_type == "CSRF":
            if evidence.get("tool") == "Wapiti":
                codes.append("WAPITI_SCAN_COMPLETED")
                csrf_findings = evidence.get("csrf_findings") or []
                if len(csrf_findings) > 0:
                    codes.append("CONFIRMED_CSRF_FINDINGS")
                elif evidence.get("verification_completed"):
                    codes.append("NO_CONFIRMED_CSRF")
            else:
                if evidence.get("session_context_available"):
                    codes.append("AUTHENTICATED_SESSION_AVAILABLE")
                if evidence.get("baseline_action_success"):
                    codes.append("BASELINE_ACTION_SUCCESS")
                if evidence.get("state_changing_indicated"):
                    codes.append("STATE_CHANGING_INDICATED")

                omitted_success = evidence.get("omitted_token_action_success")
                modified_success = evidence.get("modified_token_action_success")

                if omitted_success is False:
                    codes.append("OMITTED_TOKEN_REJECTED")
                elif omitted_success is True:
                    codes.append("OMITTED_TOKEN_SUCCESS")

                if modified_success is False:
                    codes.append("MODIFIED_TOKEN_REJECTED")
                elif modified_success is True:
                    codes.append("MODIFIED_TOKEN_SUCCESS")

                if verdict == "FALSE_POSITIVE" and omitted_success is False and modified_success is False:
                    codes.append("CSRF_PROTECTION_VALIDATED")

        elif vuln_type in ("LFI", "OPEN_REDIRECT", "CRLF_INJECTION"):
            codes.append("LOXS_SCAN_COMPLETED")
            findings = evidence.get("findings") or []
            if verdict == "TRUE_POSITIVE" and len(findings) > 0:
                codes.append(f"CONFIRMED_{vuln_type}_DETECTED")
            elif verdict == "FALSE_POSITIVE":
                codes.append(f"NO_CONFIRMED_{vuln_type}")
            corro = evidence.get("corroboration")
            if corro and corro.get("agrees"):
                codes.append("CROSS_VERIFIER_CORROBORATED")

        if not reachable:
            codes.append("TARGET_UNREACHABLE")
        if exec_status != "SUCCESS":
            codes.append("TOOL_EXECUTION_FAILED")
        if not parsed:
            codes.append("RAW_OUTPUT_PARSE_FAILED")

        return codes

    @classmethod
    def build_evidence_indicators(cls, evidence: Dict[str, Any], verdict: str, vuln_type: str) -> List[str]:
        indicators = []
        if evidence.get("target_reachable"):
            indicators.append("Target endpoint responded to HTTP verification requests.")
        else:
            indicators.append("Target endpoint was unreachable during verification.")

        if evidence.get("verification_completed"):
            indicators.append("Security tool verification scan completed full parameter analysis.")

        if vuln_type == "SQL_INJECTION":
            injections = evidence.get("confirmed_injections") or evidence.get("injections") or []
            if len(injections) > 0:
                techs = [i.get("technique", "SQLi") for i in injections if isinstance(i, dict)]
                indicators.append(f"SQLMap confirmed {len(injections)} injection vector(s): {', '.join(set(techs))}.")
            else:
                indicators.append("SQLMap tested target parameter across active techniques and found zero injectability vectors.")

        elif vuln_type == "XSS":
            findings = evidence.get("confirmed_findings") or evidence.get("findings") or []
            if len(findings) > 0:
                indicators.append(f"Dalfox confirmed {len(findings)} reflected XSS payload execution trigger(s).")
            else:
                indicators.append("Dalfox completed active XSS verification and reported zero confirmed XSS findings.")

        elif vuln_type == "CSRF":
            tool = evidence.get("tool")
            if tool == "Wapiti":
                csrf_findings = evidence.get("csrf_findings") or []
                if len(csrf_findings) > 0:
                    indicators.append(f"Wapiti confirmed {len(csrf_findings)} CSRF vulnerability trigger(s).")
                else:
                    indicators.append("Wapiti completed active CSRF verification and reported zero confirmed CSRF findings.")
            else:
                if evidence.get("omitted_token_action_success") is False:
                    indicators.append("Target application rejected requests when CSRF token was omitted.")
                if evidence.get("modified_token_action_success") is False:
                    indicators.append("Target application rejected requests when CSRF token was modified/tampered.")

        elif vuln_type in ("LFI", "OPEN_REDIRECT", "CRLF_INJECTION"):
            findings = evidence.get("findings") or []
            label = {"LFI": "Local File Inclusion", "OPEN_REDIRECT": "Open Redirect", "CRLF_INJECTION": "CRLF/header injection"}.get(vuln_type, vuln_type)
            if len(findings) > 0:
                indicators.append(f"Loxs confirmed {len(findings)} {label} payload(s) with matching success signatures.")
            else:
                indicators.append(f"Loxs completed active {label} verification and reported zero confirmed findings.")
            corro = evidence.get("corroboration")
            if corro and corro.get("agrees"):
                indicators.append(f"Independently corroborated by Loxs's {corro.get('technique', 'second-opinion')} technique.")

        return indicators

    @classmethod
    def build_why_not_reasons(cls, evidence: Dict[str, Any], verdict: str, vuln_type: str) -> List[str]:
        reasons = []
        tool = evidence.get("tool")
        if verdict == "UNVERIFIABLE":
            if not evidence.get("target_reachable"):
                reasons.append("Target endpoint was unreachable, preventing security verification.")
            elif evidence.get("execution_status") != "SUCCESS":
                reasons.append("Security tool execution encountered a process or environment failure.")
            elif not evidence.get("raw_output_parsed"):
                reasons.append("Tool raw output could not be parsed into standardized evidence.")
            else:
                reasons.append("Verification could not complete due to missing target credentials or environment constraints.")
            return reasons

        if verdict == "FALSE_POSITIVE":
            if vuln_type == "SQL_INJECTION":
                reasons.append("No confirmed SQL injection syntax errors, time delays, or boolean inference responses were observed.")
                reasons.append("SQLMap active scan completed all requested techniques without confirming injectability.")
            elif vuln_type == "XSS":
                reasons.append("No confirmed XSS findings were reported by Dalfox.")
                reasons.append("Dalfox completed the verification without detecting a confirmed XSS finding.")
            elif vuln_type == "CSRF":
                if tool == "Wapiti":
                    reasons.append("No confirmed CSRF findings were reported by Wapiti.")
                    reasons.append("Wapiti completed the verification without detecting a confirmed CSRF finding.")
                else:
                    reasons.append("Token omission probe was rejected by the target application.")
                    reasons.append("Token modification/tampering probe was rejected by the target application.")
                    reasons.append("CSRF protection mechanism was validated active and effective.")
            elif vuln_type in ("LFI", "OPEN_REDIRECT", "CRLF_INJECTION"):
                reasons.append("No Loxs payload matched a known success signature for this vulnerability class.")
                reasons.append("Active verification completed all tested payloads without reproducing the reported behavior.")
            reasons.append("Active verification did not reproduce the reported vulnerability behavior.")

        return reasons

    @classmethod
    def build_summary(cls, request: VerificationRequestModel, tool: str, verdict: str, vuln_type: str, parameter: str, evidence: Dict[str, Any] = None) -> str:
        evidence = evidence or {}
        if verdict == "TRUE_POSITIVE":
            return f"Independent verification using {tool} reproduced the reported {vuln_type} vulnerability on parameter '{parameter}'."
        elif verdict == "FALSE_POSITIVE":
            total_reqs = evidence.get("total_requests")
            if total_reqs is not None and isinstance(total_reqs, (int, float)):
                return f"Independent verification using {tool} tested parameter '{parameter}' and completed {total_reqs} HTTP verification requests without reproducing the reported {vuln_type} finding."
            else:
                return f"Independent verification using {tool} tested parameter '{parameter}' and completed successfully without reproducing the reported {vuln_type} finding."
        else:
            return f"Independent verification of {vuln_type} on parameter '{parameter}' could not be completed cleanly due to execution or target environment constraints."

    @classmethod
    def build_conclusion(cls, evidence: Dict[str, Any], verdict: str, vuln_type: str, parameter: str, tool: str) -> str:
        if verdict == "TRUE_POSITIVE":
            return (
                f"The verified evidence confirms that parameter '{parameter}' is vulnerable to {vuln_type}. "
                f"Active verification with {tool} successfully confirmed exploitable vulnerability indicators."
            )
        elif verdict == "FALSE_POSITIVE":
            return (
                f"Active verification using {tool} independently tested parameter '{parameter}' against {request_summary_phrase(evidence)}. "
                f"The collected evidence supports classifying the scanner report as a FALSE_POSITIVE."
            )
        else:
            reason = evidence.get("failure_reason") or evidence.get("reason") or "Target unreachable or tool failure."
            return f"Verification could not establish whether the reported vulnerability is exploitable ({reason})."

    @classmethod
    def build_recommendation(cls, verdict: str, vuln_type: str, parameter: str) -> str:
        if verdict == "TRUE_POSITIVE":
            if vuln_type == "SQL_INJECTION":
                return f"Remediate parameter '{parameter}' immediately using parameterized SQL queries or ORM prepared statements."
            elif vuln_type == "XSS":
                return f"Remediate parameter '{parameter}' immediately by applying contextual HTML entity encoding and strict Content-Security-Policy (CSP)."
            elif vuln_type == "CSRF":
                return "Implement anti-CSRF tokens (SameSite=Strict cookies and per-session cryptographically secure CSRF tokens) on all state-changing endpoints."
            elif vuln_type == "LFI":
                return f"Remediate parameter '{parameter}' by allowlisting permitted filenames/paths, disabling dynamic file includes, and rejecting path-traversal sequences server-side."
            elif vuln_type == "OPEN_REDIRECT":
                return f"Remediate parameter '{parameter}' by validating redirect targets against an allowlist of known-internal paths instead of trusting user-supplied URLs."
            elif vuln_type == "CRLF_INJECTION":
                return f"Remediate parameter '{parameter}' by stripping/rejecting CR (%0d) and LF (%0a) sequences before they reach response headers."
            return f"Remediate vulnerable parameter '{parameter}' following standard secure coding guidelines."
        elif verdict == "FALSE_POSITIVE":
            return f"No remediation required for parameter '{parameter}'. Verification evidence indicates the scanner alert is a false positive."
        else:
            return "Check target reachability, network connectivity, and session credentials, then rerun automated verification."

def request_summary_phrase(evidence: Dict[str, Any]) -> str:
    count = len(evidence.get("confirmed_injections", [])) or len(evidence.get("confirmed_findings", []))
    if count > 0:
        return f"{count} confirmed indicators"
    return "all active test probes without reproducing the alert"
