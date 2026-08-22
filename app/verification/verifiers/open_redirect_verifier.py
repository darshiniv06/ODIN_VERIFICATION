import time
from datetime import datetime
from sqlalchemy.orm import Session
from app.verification.verifiers.base_verifier import BaseVerifier
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.harness.scope_policy import ScopePolicy
from app.harness.execution_policy import ExecutionPolicy
from app.harness.audit_logger import AuditLogger
from app.adapters.loxs_adapter import LoxsAdapter

class OpenRedirectVerifier(BaseVerifier):
    """Open Redirect verifier. Tool: Loxs (native reimplementation, see
    app/hubs/_loxs_impl.py). Reads the raw Location header without
    following the redirect -- no live traffic ever leaves the lab to the
    canary host used to prove the vulnerability."""

    def __init__(self):
        super().__init__("OPEN_REDIRECT", "open_redirect_cases.json")
        self.adapter = LoxsAdapter()

    def verify(self, request: VerificationRequestModel, db: Session) -> VerificationResultModel:
        start_time = datetime.utcnow()
        start_perf = time.time()

        if not ScopePolicy.validate_target(request.target_url):
            AuditLogger.log_execution(
                db=db, finding_id=request.finding_id, verifier="OpenRedirectVerifier", adapter="LoxsAdapter",
                tool="Loxs", target=request.target_url, start_time=start_time,
                status="BLOCKED_BY_SCOPE", error="Target URL is outside the authorized testing scope.",
                result_status="UNVERIFIABLE"
            )
            return VerificationResultModel(
                finding_id=request.finding_id, vulnerability_type=self.vulnerability_type,
                status="UNVERIFIABLE", verifier="OpenRedirectVerifier", tool_used="Loxs",
                evidence={"reason": "Blocked by scope policy. Public target or unauthorized address."},
                request_summary=request.original_request, response_summary="", confidence="Low",
                reason="Target is outside authorized lab scope.", execution_time=time.time() - start_perf,
                errors="Scope check failed."
            )

        is_allowed, reason = ExecutionPolicy.validate_execution(request, "Loxs")
        if not is_allowed:
            AuditLogger.log_execution(
                db=db, finding_id=request.finding_id, verifier="OpenRedirectVerifier", adapter="LoxsAdapter",
                tool="Loxs", target=request.target_url, start_time=start_time,
                status="BLOCKED_BY_POLICY", error=reason, result_status="UNVERIFIABLE"
            )
            return VerificationResultModel(
                finding_id=request.finding_id, vulnerability_type=self.vulnerability_type,
                status="UNVERIFIABLE", verifier="OpenRedirectVerifier", tool_used="Loxs",
                evidence={"reason": f"Execution policy violation: {reason}"},
                request_summary=request.original_request, response_summary="", confidence="Low",
                reason=f"Execution blocked by policy: {reason}", execution_time=time.time() - start_perf,
                errors=reason
            )

        from app.classification.rule_engine import RuleEngine

        is_param_valid, orig_param, req_param, param_reason = self.validate_parameter_binding(request, db)
        if not is_param_valid:
            evidence_data = {
                "tool": "Loxs", "execution_status": "FAILED", "target": request.target_url,
                "method": request.http_method, "parameter": req_param, "target_reachable": False,
                "verification_completed": False, "raw_output_parsed": False,
                "parameter_binding_valid": False, "original_parameter": orig_param,
                "tested_parameter": req_param, "parameter_binding_reason": param_reason,
                "vulnerability_detected": False, "findings": [], "details": param_reason, "reason": param_reason
            }
            AuditLogger.log_execution(
                db=db, finding_id=request.finding_id, verifier="OpenRedirectVerifier", adapter="LoxsAdapter",
                tool="Loxs", target=request.target_url, start_time=start_time,
                status="FAILED", error=param_reason, result_status="UNVERIFIABLE"
            )
            return VerificationResultModel(
                finding_id=request.finding_id, vulnerability_type=self.vulnerability_type,
                status="UNVERIFIABLE", verifier="OpenRedirectVerifier", tool_used="Loxs", evidence=evidence_data,
                request_summary=request.original_request or f"{request.http_method} {request.target_url}",
                response_summary="", confidence="Low", reason=param_reason,
                execution_time=time.time() - start_perf, errors=param_reason
            )

        status_code = "SUCCESS"
        error_msg = None
        adapter_res = {}
        try:
            adapter_res = self.adapter.execute_open_redirect(request)
            evidence = adapter_res.get("evidence", {})
            evidence["parameter_binding_valid"] = True
            evidence["original_parameter"] = orig_param
            evidence["tested_parameter"] = req_param
            evidence["parameter_binding_reason"] = "Parameter binding valid."
            result_status = RuleEngine.classify_open_redirect(evidence)
            error_msg = adapter_res.get("error")
            if error_msg:
                status_code = "FAILED"
        except Exception as e:
            status_code = "FAILED"
            error_msg = str(e)
            result_status = "UNVERIFIABLE"
            adapter_res = {"evidence": {"execution_status": "FAILED", "error": error_msg}, "raw_result": None}

        AuditLogger.log_execution(
            db=db, finding_id=request.finding_id, verifier="OpenRedirectVerifier", adapter="LoxsAdapter",
            tool="Loxs", target=request.target_url, start_time=start_time,
            status=status_code, error=error_msg, result_status=result_status
        )

        req_summary = f"Loxs Open Redirect verification run against target parameter.\nURL: {request.target_url}\nMethod: {request.http_method}"
        res_summary = f"Loxs Open Redirect check complete. Status: {status_code}\nFindings: {len(adapter_res.get('evidence', {}).get('findings', []))}"

        return VerificationResultModel(
            finding_id=request.finding_id, vulnerability_type=self.vulnerability_type,
            status=result_status, verifier="OpenRedirectVerifier", tool_used="Loxs",
            evidence=adapter_res.get("evidence", {}), request_summary=req_summary, response_summary=res_summary,
            confidence="High" if result_status in ("TRUE_POSITIVE", "FALSE_POSITIVE") else "Low",
            reason=adapter_res.get("evidence", {}).get("details", "No detailed explanation returned from tool."),
            execution_time=time.time() - start_perf, errors=error_msg,
            raw_tool_result=adapter_res.get("raw_result"), raw_tool_log=adapter_res.get("raw_log")
        )
