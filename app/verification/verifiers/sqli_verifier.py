import time
from datetime import datetime
from sqlalchemy.orm import Session
from app.verification.verifiers.base_verifier import BaseVerifier
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.harness.scope_policy import ScopePolicy
from app.harness.execution_policy import ExecutionPolicy
from app.harness.audit_logger import AuditLogger
from app.adapters.sqlmap_adapter import SqlMapAdapter

from app.config import settings

class SqliVerifier(BaseVerifier):
    def __init__(self):
        super().__init__("SQL_INJECTION", "sqli_cases.json")
        self.adapter = SqlMapAdapter()

    def verify(self, request: VerificationRequestModel, db: Session, mode: str = None) -> VerificationResultModel:
        start_time = datetime.utcnow()
        start_perf = time.time()

        selected_mode = (mode or getattr(settings, "SQLI_DEFAULT_MODE", "LITE")).upper()
        if selected_mode not in ("LITE", "FULL", "AUTO"):
            selected_mode = "LITE"

        # 1. Scope Policy Check
        if not ScopePolicy.validate_target(request.target_url):
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="SqliVerifier",
                adapter="SqlMapAdapter",
                tool="SQLMap",
                target=request.target_url,
                start_time=start_time,
                status="BLOCKED_BY_SCOPE",
                error="Target URL is outside the authorized testing scope.",
                result_status="UNVERIFIABLE"
            )
            evidence_data = {
                "selected_mode": selected_mode,
                "executed_mode": selected_mode,
                "escalated": False,
                "executions": [],
                "reason": "Blocked by scope policy. Public target or unauthorized address.",
                "target_reachable": False,
                "verification_completed": False,
                "vulnerability_detected": False,
                "conclusive": False,
                "profile": selected_mode,
                "techniques_tested": "NONE"
            }
            return VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=self.vulnerability_type,
                status="UNVERIFIABLE",
                verifier="SqliVerifier",
                tool_used="SQLMap",
                evidence=evidence_data,
                request_summary=request.original_request or f"{request.http_method} {request.target_url}",
                response_summary="",
                confidence="Low",
                reason="Target is outside authorized lab scope.",
                execution_time=time.time() - start_perf,
                errors="Scope check failed."
            )

        # 2. Execution Policy Check
        is_allowed, reason = ExecutionPolicy.validate_execution(request, "SQLMap")
        if not is_allowed:
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="SqliVerifier",
                adapter="SqlMapAdapter",
                tool="SQLMap",
                target=request.target_url,
                start_time=start_time,
                status="BLOCKED_BY_POLICY",
                error=reason,
                result_status="UNVERIFIABLE"
            )
            evidence_data = {
                "selected_mode": selected_mode,
                "executed_mode": selected_mode,
                "escalated": False,
                "executions": [],
                "reason": f"Execution policy violation: {reason}",
                "target_reachable": False,
                "verification_completed": False,
                "vulnerability_detected": False,
                "conclusive": False,
                "profile": selected_mode,
                "techniques_tested": "NONE"
            }
            return VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=self.vulnerability_type,
                status="UNVERIFIABLE",
                verifier="SqliVerifier",
                tool_used="SQLMap",
                evidence=evidence_data,
                request_summary=request.original_request or f"{request.http_method} {request.target_url}",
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
                "selected_mode": selected_mode,
                "executed_mode": selected_mode,
                "escalated": False,
                "executions": [],
                "tool": "SQLMap",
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
                "confirmed_injections": [],
                "details": param_reason,
                "reason": param_reason
            }
            AuditLogger.log_execution(
                db=db,
                finding_id=request.finding_id,
                verifier="SqliVerifier",
                adapter="SqlMapAdapter",
                tool="SQLMap",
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
                verifier="SqliVerifier",
                tool_used="SQLMap",
                evidence=evidence_data,
                request_summary=request.original_request or f"{request.http_method} {request.target_url}",
                response_summary="",
                confidence="Low",
                reason=param_reason,
                execution_time=time.time() - start_perf,
                errors=param_reason
            )

        # 3b. Session-context transparency -- see the identical check (and
        # full rationale) in xss_verifier.py. Same failure mode applies
        # here: an auth-gated SQLi page tested with no session cookie
        # silently redirects to login instead of the real page, and SQLMap
        # correctly finds nothing injectable on a login form -- which then
        # reads as a confirmed FALSE_POSITIVE instead of "couldn't reach
        # the real target." Does not change the verdict; just surfaces the
        # caveat live instead of silently.
        if not request.cookies:
            try:
                from app.streaming.live_console_manager import live_console_manager
                live_console_manager.publish_event(
                    finding_id=request.finding_id,
                    tool="SQLMap",
                    level="WARNING",
                    stage="SESSION_CONTEXT",
                    message=(
                        "[SQLMap] No session cookies attached to this finding -- "
                        "if this target requires authentication, this scan may be "
                        "silently redirected to a login page rather than reaching "
                        "the real vulnerable endpoint, which would make a "
                        "FALSE_POSITIVE verdict here unreliable. Re-export the "
                        "scanner report with full request/response capture "
                        "(cookies included) if this finding needs a trustworthy "
                        "verdict."
                    ),
                )
            except Exception:
                pass

        # 4. Execute Profile Runs based on selected_mode

        # Payload mutation pre-verification step (spec §9.1, opt-in via
        # ENABLE_PAYLOAD_MUTATION): one-shot, no loop -- fingerprint the
        # target from the finding's own scanner-captured headers, ask the
        # LLM for at most a few sqlmap --tamper scripts, then run exactly
        # once with them applied. Any failure here (LLM unreachable,
        # malformed output) silently falls back to unmutated default
        # behavior; it must never block verification.
        extra_tamper = None
        if getattr(settings, "ENABLE_PAYLOAD_MUTATION", False):
            try:
                from app.ai.tool_orchestrator import PayloadMutator
                mutator = PayloadMutator()
                fingerprint = mutator.fingerprint_from_headers(request.headers or {})
                extra_tamper = mutator.mutate_sqli_tamper(fingerprint) or None
            except Exception as e:
                extra_tamper = None

        executions = []
        escalated = False
        final_status = "UNVERIFIABLE"
        last_adapter_res = {}

        if selected_mode == "LITE":
            # CRITICAL FIX: this branch used to treat a LITE-profile
            # inconclusive/negative result as final, full stop -- it never
            # escalated to FULL, regardless of SQLI_AUTO_ESCALATE. That
            # setting's escalation logic only lived in the "AUTO Mode"
            # branch below, so it silently had NO effect whenever `mode`
            # resolved to plain "LITE" -- which is exactly what happens
            # for every target whose engagement scan-mode is "SAFE" (the
            # default for any target that hasn't explicitly been set to
            # CUSTOM; see VerificationOrchestrator's
            # {"SAFE": "LITE", "INTRUSIVE": "FULL", "CUSTOM": "AUTO"}
            # mapping). LITE's profile is deliberately shallow (level=1,
            # risk=1, technique=BEU only, no time-based/stacked-query
            # tests) and its boolean-based-blind check in particular is
            # timing/content-diff sensitive against a live, session-based
            # target -- it can easily miss a genuinely exploitable
            # injection that a FULL pass reliably confirms (this is the
            # exact "same finding, same target, TRUE_POSITIVE one run /
            # UNVERIFIABLE the next" flakiness observed in testing: one
            # run happened to go through the AUTO path and escalate,
            # another went through this LITE-only path and never got the
            # chance to). Auto-escalating here too makes
            # SQLI_AUTO_ESCALATE actually mean what its name says,
            # regardless of which code path resolved `mode`.
            res_lite = self.adapter.execute(request, settings.SQLI_LITE_PROFILE, extra_tamper=extra_tamper)
            lite_ev = res_lite.get("evidence", {})
            executions.append(lite_ev)
            last_adapter_res = res_lite
            verdict = RuleEngine.classify_sqli(lite_ev)

            if verdict == "TRUE_POSITIVE":
                final_status = "TRUE_POSITIVE"
            elif verdict in ("LITE_INCONCLUSIVE", "FALSE_POSITIVE") and settings.SQLI_AUTO_ESCALATE:
                escalated = True
                res_full = self.adapter.execute(request, settings.SQLI_FULL_PROFILE, extra_tamper=extra_tamper)
                full_ev = res_full.get("evidence", {})
                executions.append(full_ev)
                last_adapter_res = res_full
                verdict_full = RuleEngine.classify_sqli(full_ev)
                final_status = "FALSE_POSITIVE" if verdict_full == "LITE_INCONCLUSIVE" else verdict_full
            elif verdict == "LITE_INCONCLUSIVE":
                final_status = "UNVERIFIABLE"
            else:
                final_status = verdict

        elif selected_mode == "FULL":
            res_full = self.adapter.execute(request, settings.SQLI_FULL_PROFILE, extra_tamper=extra_tamper)
            full_ev = res_full.get("evidence", {})
            executions.append(full_ev)
            last_adapter_res = res_full
            verdict = RuleEngine.classify_sqli(full_ev)
            if verdict == "LITE_INCONCLUSIVE":
                final_status = "FALSE_POSITIVE"
            else:
                final_status = verdict

        else:  # AUTO Mode
            res_lite = self.adapter.execute(request, settings.SQLI_LITE_PROFILE, extra_tamper=extra_tamper)
            lite_ev = res_lite.get("evidence", {})
            executions.append(lite_ev)
            last_adapter_res = res_lite
            verdict_lite = RuleEngine.classify_sqli(lite_ev)

            if verdict_lite == "TRUE_POSITIVE":
                final_status = "TRUE_POSITIVE"
            elif verdict_lite == "UNVERIFIABLE":
                final_status = "UNVERIFIABLE"
            elif verdict_lite == "LITE_INCONCLUSIVE" or verdict_lite == "FALSE_POSITIVE":
                if settings.SQLI_AUTO_ESCALATE:
                    escalated = True
                    res_full = self.adapter.execute(request, settings.SQLI_FULL_PROFILE, extra_tamper=extra_tamper)
                    full_ev = res_full.get("evidence", {})
                    executions.append(full_ev)
                    last_adapter_res = res_full
                    verdict_full = RuleEngine.classify_sqli(full_ev)
                    if verdict_full == "LITE_INCONCLUSIVE":
                        final_status = "FALSE_POSITIVE"
                    else:
                        final_status = verdict_full
                else:
                    final_status = "UNVERIFIABLE"

        # Cross-verifier corroboration (hackathon novelty #1, spec-adjacent):
        # once sqlmap has ALREADY reached TRUE_POSITIVE on its own, ask Loxs's
        # independent time-based blind-SQLi technique for a second opinion.
        # This never runs standalone and never downgrades a verdict -- it
        # only bumps confidence when two independent tools agree, and is
        # fully opt-out via ENABLE_CORROBORATION.
        corroboration = None
        if final_status == "TRUE_POSITIVE" and getattr(settings, "ENABLE_CORROBORATION", True):
            try:
                from app.adapters.loxs_adapter import LoxsAdapter
                loxs = LoxsAdapter()
                if loxs.health_check():
                    corro_res = loxs.corroborate_sqli(request)
                    corro_ev = corro_res.get("evidence", {})
                    agrees = bool(corro_ev.get("vulnerability_detected"))
                    corroboration = {
                        "tool": "Loxs",
                        "technique": "time_based_blind_sqli",
                        "agrees": agrees,
                        "details": corro_ev.get("details"),
                        "raw_log": corro_res.get("raw_log"),
                    }
            except Exception as e:
                corroboration = {"tool": "Loxs", "error": str(e), "agrees": False}

        # Construct final aggregated evidence model preserving both executions
        import copy
        final_evidence = copy.deepcopy(last_adapter_res.get("evidence", {}))
        final_evidence["parameter_binding_valid"] = True
        final_evidence["original_parameter"] = orig_param
        final_evidence["tested_parameter"] = req_param
        final_evidence["parameter_binding_reason"] = "Parameter binding valid."
        final_evidence["selected_mode"] = selected_mode
        final_evidence["executed_mode"] = "FULL" if escalated or selected_mode == "FULL" else "LITE"
        final_evidence["escalated"] = escalated
        final_evidence["executions"] = copy.deepcopy(executions)
        final_evidence["target_reachable"] = all(e.get("target_reachable", False) for e in executions) if executions else False
        final_evidence["verification_completed"] = all(e.get("verification_completed", False) for e in executions) if executions else False
        final_evidence["vulnerability_detected"] = (final_status == "TRUE_POSITIVE")
        final_evidence["conclusive"] = (final_status in ("TRUE_POSITIVE", "FALSE_POSITIVE"))
        if corroboration is not None:
            final_evidence["corroboration"] = corroboration

        # Log to Audit Logger
        error_msg = last_adapter_res.get("error")
        status_code = "FAILED" if final_status == "UNVERIFIABLE" and error_msg else "SUCCESS"

        AuditLogger.log_execution(
            db=db,
            finding_id=request.finding_id,
            verifier="SqliVerifier",
            adapter="SqlMapAdapter",
            tool="SQLMap",
            target=request.target_url,
            start_time=start_time,
            status=status_code,
            error=error_msg,
            result_status=final_status
        )

        import json
        req_summary = (
            "ORIGINAL:\n"
            f"{request.original_request}\n\n"
            "VERIFICATION:\n"
            f"{request.http_method} {request.target_url}\n"
        )
        headers_to_show = request.headers or {}
        for k, v in headers_to_show.items():
            req_summary += f"{k}: {v}\n"
        if request.body_parameters:
            req_summary += f"Body: {json.dumps(request.body_parameters)}\n"
        req_summary += f"parameter={request.verification_metadata.get('parameter') or 'email'}"

        res_summary = (
            f"SQLMap output parsing complete. Status code: {status_code}\n"
            f"Selected Mode: {selected_mode} | Escalated: {escalated} | Final Status: {final_status}\n"
            f"Injections found: {len(final_evidence.get('injections', []))}"
        )

        reason = final_evidence.get("details") or f"Verification completed under {selected_mode} mode."
        confidence = "High" if final_status in ("TRUE_POSITIVE", "FALSE_POSITIVE") else "Low"
        if corroboration and corroboration.get("agrees"):
            confidence = "Certain"
            reason = f"{reason} Confirmed independently by SQLMap AND Loxs (time-based blind SQLi)."

        return VerificationResultModel(
            finding_id=request.finding_id,
            vulnerability_type=self.vulnerability_type,
            status=final_status,
            verifier="SqliVerifier",
            tool_used="SQLMap",
            evidence=final_evidence,
            request_summary=req_summary,
            response_summary=res_summary,
            confidence=confidence,
            reason=reason,
            execution_time=time.time() - start_perf,
            errors=error_msg,
            raw_tool_result=last_adapter_res.get("raw_result"),
            raw_tool_log=last_adapter_res.get("raw_log")
        )
