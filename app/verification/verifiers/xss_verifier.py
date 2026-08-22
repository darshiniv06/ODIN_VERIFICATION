import time
from datetime import datetime
from sqlalchemy.orm import Session
from app.verification.verifiers.base_verifier import BaseVerifier
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.harness.scope_policy import ScopePolicy
from app.harness.execution_policy import ExecutionPolicy
from app.harness.audit_logger import AuditLogger
from app.adapters.dalfox_adapter import DalfoxAdapter
from app.config import settings

class XssVerifier(BaseVerifier):
    def __init__(self):
        super().__init__("XSS", "xss_cases.json")
        self.adapter = DalfoxAdapter()

    def verify(self, request: VerificationRequestModel, db: Session) -> VerificationResultModel:
        start_time = datetime.utcnow()
        start_perf = time.time()
        
        # 1. Scope Policy Check
        if not ScopePolicy.validate_target(request.target_url):
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="XssVerifier",
                adapter="DalfoxAdapter",
                tool="Dalfox",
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
                verifier="XssVerifier",
                tool_used="Dalfox",
                evidence={"reason": "Blocked by scope policy. Public target or unauthorized address."},
                request_summary=request.original_request,
                response_summary="",
                confidence="Low",
                reason="Target is outside authorized lab scope.",
                execution_time=time.time() - start_perf,
                errors="Scope check failed."
            )

        # 2. Execution Policy Check
        is_allowed, reason = ExecutionPolicy.validate_execution(request, "Dalfox")
        if not is_allowed:
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="XssVerifier",
                adapter="DalfoxAdapter",
                tool="Dalfox",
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
                verifier="XssVerifier",
                tool_used="Dalfox",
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
                "tool": "Dalfox",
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
                "confirmed_findings": [],
                "details": param_reason,
                "reason": param_reason
            }
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="XssVerifier",
                adapter="DalfoxAdapter",
                tool="Dalfox",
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
                verifier="XssVerifier",
                tool_used="Dalfox",
                evidence=evidence_data,
                request_summary=request.original_request or f"{request.http_method} {request.target_url}",
                response_summary="",
                confidence="Low",
                reason=param_reason,
                execution_time=time.time() - start_perf,
                errors=param_reason
            )

        # 3b. Session-context transparency (mirrors CsrfVerifier's honesty
        # check at csrf_verifier.py:146, extended here after a real
        # incident this session: a DVWA XSS finding ingested WITHOUT a
        # session cookie attached -- e.g. a ZAP report exported without the
        # "with Requests and Responses" detail level -- gets replayed
        # against an auth-gated page, silently lands on the login redirect
        # instead of the real vulnerable page, finds no reflected payload
        # there (correctly, since it never reached the real page), and
        # comes back as a *confirmed* FALSE_POSITIVE. That verdict is
        # technically consistent with what was actually tested, but it's
        # misleading: it reads as "we tested this and it's clean," when
        # what really happened is "we couldn't reach the real page at
        # all." This doesn't change the verdict (RuleEngine's
        # classification stays deterministic off the adapter's actual
        # evidence, unchanged) -- it just makes that caveat visible, live,
        # instead of silent, the same way CSRF's fallback already does.
        if not request.cookies:
            try:
                from app.streaming.live_console_manager import live_console_manager
                live_console_manager.publish_event(
                    finding_id=request.finding_id,
                    tool="Dalfox",
                    level="WARNING",
                    stage="SESSION_CONTEXT",
                    message=(
                        "[Dalfox] No session cookies attached to this finding -- "
                        "if this target requires authentication, this request may "
                        "be silently redirected to a login page rather than "
                        "reaching the real vulnerable endpoint, which would make "
                        "a FALSE_POSITIVE verdict here unreliable. Re-export the "
                        "scanner report with full request/response capture "
                        "(cookies included) if this finding needs a trustworthy "
                        "verdict."
                    ),
                )
            except Exception:
                pass

        # 4. Execute Verification via Adapter

        # Payload mutation pre-verification step (spec §9.1, opt-in via
        # ENABLE_PAYLOAD_MUTATION): see sqli_verifier.py for the identical
        # pattern/rationale. One-shot, falls back silently to unmutated
        # default behavior on any failure.
        extra_payloads = None
        if getattr(settings, "ENABLE_PAYLOAD_MUTATION", False):
            try:
                from app.ai.tool_orchestrator import PayloadMutator
                mutator = PayloadMutator()
                fingerprint = mutator.fingerprint_from_headers(request.headers or {})
                extra_payloads = mutator.mutate_xss_payloads(fingerprint, req_param or "") or None
            except Exception:
                extra_payloads = None

        status_code = "SUCCESS"
        error_msg = None
        adapter_res = {}

        try:
            adapter_res = self.adapter.execute(request, extra_payloads=extra_payloads)
            evidence = adapter_res.get("evidence", {})
            evidence["parameter_binding_valid"] = True
            evidence["original_parameter"] = orig_param
            evidence["tested_parameter"] = req_param
            evidence["parameter_binding_reason"] = "Parameter binding valid."
            result_status = RuleEngine.classify_xss(evidence)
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
                    "execution_status": "FAILED",
                    "error": error_msg,
                    "parameter_binding_valid": True,
                    "original_parameter": orig_param,
                    "tested_parameter": req_param
                },
                "raw_result": None
            }

        # Cross-verifier corroboration (hackathon novelty #1): once dalfox
        # has ALREADY reached TRUE_POSITIVE, ask Loxs's independent
        # Selenium alert()-based DOM execution check for a second opinion.
        # Never standalone, never downgrades -- only bumps confidence.
        # This same Selenium session also captures the PoC screenshot
        # (hackathon novelty #4) when confirmed, so it's run whenever EITHER
        # feature is enabled -- one headless-Chrome launch serves both
        # purposes rather than two.
        corroboration = None
        want_corroboration = getattr(settings, "ENABLE_CORROBORATION", True)
        want_screenshot = getattr(settings, "ENABLE_POC_SCREENSHOTS", False)
        if result_status == "TRUE_POSITIVE" and (want_corroboration or want_screenshot):
            try:
                from app.adapters.loxs_adapter import LoxsAdapter
                loxs = LoxsAdapter()
                if loxs.health_check() and loxs.is_selenium_available():
                    corro_res = loxs.corroborate_xss(request)
                    corro_ev = corro_res.get("evidence", {})
                    agrees = bool(corro_ev.get("vulnerability_detected"))
                    if want_corroboration:
                        corroboration = {
                            "tool": "Loxs",
                            "technique": "selenium_alert_dom_execution",
                            "agrees": agrees,
                            "details": corro_ev.get("details"),
                            "raw_log": corro_res.get("raw_log"),
                        }
                    if corro_ev.get("poc_screenshot"):
                        evidence["poc_screenshot"] = corro_ev.get("poc_screenshot")
            except Exception as e:
                if want_corroboration:
                    corroboration = {"tool": "Loxs", "error": str(e), "agrees": False}

        if corroboration is not None:
            evidence["corroboration"] = corroboration
        adapter_res["evidence"] = evidence

        # 5. Audit Log Execution
        AuditLogger.log_execution(
            db=db,
            finding_id=request.finding_id,
            verifier="XssVerifier",
            adapter="DalfoxAdapter",
            tool="Dalfox",
            target=request.target_url,
            start_time=start_time,
            status=status_code,
            error=error_msg,
            result_status=result_status
        )

        req_summary = f"Dalfox verification run against target parameters.\nURL: {request.target_url}\nMethod: {request.http_method}"
        res_summary = f"Dalfox output parsing complete. Status code: {status_code}\nVulnerabilities found: {len(adapter_res.get('evidence', {}).get('findings', []))}"

        confidence = "High" if result_status in ("TRUE_POSITIVE", "FALSE_POSITIVE") else "Low"
        reason = adapter_res.get("evidence", {}).get("details", "No detailed explanation returned from tool.")
        if corroboration and corroboration.get("agrees"):
            confidence = "Certain"
            reason = f"{reason} Confirmed independently by Dalfox AND Loxs (Selenium alert() DOM execution)."

        return VerificationResultModel(
            finding_id=request.finding_id,
            vulnerability_type=self.vulnerability_type,
            status=result_status,
            verifier="XssVerifier",
            tool_used="Dalfox",
            evidence=adapter_res.get("evidence", {}),
            request_summary=req_summary,
            response_summary=res_summary,
            confidence=confidence,
            reason=reason,
            execution_time=time.time() - start_perf,
            errors=error_msg,
            raw_tool_result=adapter_res.get("raw_result"),
            raw_tool_log=adapter_res.get("raw_log")
        )
