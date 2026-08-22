import time
from datetime import datetime
from sqlalchemy.orm import Session
from app.verification.verifiers.base_verifier import BaseVerifier
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.harness.scope_policy import ScopePolicy
from app.harness.execution_policy import ExecutionPolicy
from app.harness.audit_logger import AuditLogger
from app.adapters.wapiti_adapter import WapitiAdapter

class CsrfVerifier(BaseVerifier):
    def __init__(self):
        super().__init__("CSRF", "csrf_cases.json")
        self.adapter = WapitiAdapter()

    def verify(self, request: VerificationRequestModel, db: Session) -> VerificationResultModel:
        start_time = datetime.utcnow()
        start_perf = time.time()
        
        # 1. Scope Policy Check
        if not ScopePolicy.validate_target(request.target_url):
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="CsrfVerifier",
                adapter="WapitiAdapter",
                tool="Wapiti",
                target=request.target_url,
                start_time=start_time,
                status="BLOCKED_BY_SCOPE",
                error="Target URL is outside the authorized testing scope.",
                result_status="UNVERIFIABLE"
            )
            return VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=self.vulnerability_type,
                status="UNVERIFIABLE",
                verifier="CsrfVerifier",
                tool_used="Wapiti",
                evidence={"reason": "Blocked by scope policy. Public target or unauthorized address."},
                request_summary=request.original_request,
                response_summary="",
                confidence="Low",
                reason="Target is outside authorized lab scope.",
                execution_time=time.time() - start_perf,
                errors="Scope check failed."
            )

        # 2. Execution Policy Check
        is_allowed, reason = ExecutionPolicy.validate_execution(request, "Wapiti")
        if not is_allowed:
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="CsrfVerifier",
                adapter="WapitiAdapter",
                tool="Wapiti",
                target=request.target_url,
                start_time=start_time,
                status="BLOCKED_BY_POLICY",
                error=reason,
                result_status="UNVERIFIABLE"
            )
            return VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=self.vulnerability_type,
                status="UNVERIFIABLE",
                verifier="CsrfVerifier",
                tool_used="Wapiti",
                evidence={"reason": f"Execution policy violation: {reason}"},
                request_summary=request.original_request,
                response_summary="",
                confidence="Low",
                reason=f"Execution blocked by policy: {reason}",
                execution_time=time.time() - start_perf,
                errors=reason
            )

        from app.classification.rule_engine import RuleEngine

        # 3. Parameter Binding Validation Check
        is_param_valid, orig_param, req_param, param_reason = self.validate_parameter_binding(request, db)
        if not is_param_valid:
            evidence_data = {
                "tool": "Wapiti",
                "execution_status": "FAILED",
                "target": request.target_url,
                "method": request.http_method,
                "parameter": req_param,
                "target_reachable": False,
                "verification_completed": False,
                "raw_output_parsed": False,
                "parameter_binding_valid": False,
                "original_parameter": orig_param,
                "tested_parameter": req_param,
                "parameter_binding_reason": param_reason,
                "vulnerability_detected": False,
                "csrf_findings": [],
                "details": param_reason,
                "reason": param_reason
            }
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="CsrfVerifier",
                adapter="WapitiAdapter",
                tool="Wapiti",
                target=request.target_url,
                start_time=start_time,
                status="FAILED",
                error=param_reason,
                result_status="UNVERIFIABLE"
            )
            return VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=self.vulnerability_type,
                status="UNVERIFIABLE",
                verifier="CsrfVerifier",
                tool_used="Wapiti",
                evidence=evidence_data,
                request_summary=request.original_request or f"{request.http_method} {request.target_url}",
                response_summary="",
                confidence="Low",
                reason=param_reason,
                execution_time=time.time() - start_perf,
                errors=param_reason
            )

        # 4. Execute Verification via Adapter
        status_code = "SUCCESS"
        error_msg = None
        adapter_res = {}

        try:
            adapter_res = self.adapter.execute(request)
            evidence = adapter_res.get("evidence", {})
            evidence["parameter_binding_valid"] = True
            evidence["original_parameter"] = orig_param
            evidence["tested_parameter"] = req_param
            evidence["parameter_binding_reason"] = "Parameter binding valid."

            # Evaluate HTTP operation properties
            method = request.http_method.upper() if request.http_method else "GET"
            state_changing = method in ("POST", "PUT", "DELETE", "PATCH") or bool(request.body_parameters)
            session_available = bool(request.cookies) or bool(request.authentication_context)
            auth_header = (request.headers or {}).get("Authorization", "")
            is_bearer = bool(auth_header and "bearer" in auth_header.lower())

            evidence["http_method"] = method
            evidence["state_changing_indicated"] = state_changing
            evidence["session_context_available"] = session_available and not is_bearer
            evidence["requires_authentication"] = True

            result_status = RuleEngine.classify_csrf(evidence)
            error_msg = adapter_res.get("error")
            if error_msg:
                status_code = "FAILED"
        except Exception as e:
            status_code = "FAILED"
            error_msg = str(e)
            result_status = "UNVERIFIABLE"
            adapter_res = {
                "status": "UNVERIFIABLE",
                "evidence": {
                    "tool": "Wapiti",
                    "execution_status": "FAILED",
                    "error": error_msg,
                    "parameter_binding_valid": True,
                    "original_parameter": orig_param,
                    "tested_parameter": req_param
                },
                "raw_result": None
            }

        # 5. Audit Log Execution
        AuditLogger.log_execution(
            db=db,
            finding_id=request.finding_id,
            verifier="CsrfVerifier",
            adapter="WapitiAdapter",
            tool="Wapiti",
            target=request.target_url,
            start_time=start_time,
            status=status_code,
            error=error_msg,
            result_status=result_status
        )

        req_summary = f"Wapiti CSRF verification run against target endpoint.\nURL: {request.target_url}\nMethod: {request.http_method}"
        res_summary = f"Wapiti output parsing complete. Status code: {status_code}\nCSRF Vulnerabilities found: {len(adapter_res.get('evidence', {}).get('csrf_findings', []))}"

        return VerificationResultModel(
            finding_id=request.finding_id,
            vulnerability_type=self.vulnerability_type,
            status=result_status,
            verifier="CsrfVerifier",
            tool_used="Wapiti",
            evidence=adapter_res.get("evidence", {}),
            request_summary=req_summary,
            response_summary=res_summary,
            confidence="High" if result_status in ("TRUE_POSITIVE", "FALSE_POSITIVE") else "Low",
            reason=adapter_res.get("evidence", {}).get("details", "No detailed explanation returned from tool."),
            execution_time=time.time() - start_perf,
            errors=error_msg,
            raw_tool_result=adapter_res.get("raw_result"),
            raw_tool_log=adapter_res.get("raw_log")
        )
