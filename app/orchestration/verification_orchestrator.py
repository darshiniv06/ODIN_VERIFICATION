import asyncio
import logging
from typing import Dict, Type, Optional
from urllib.parse import urlparse
from sqlalchemy.orm import Session
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.verification.verifiers.base_verifier import BaseVerifier
from app.verification.verifiers.sqli_verifier import SqliVerifier
from app.verification.verifiers.xss_verifier import XssVerifier
from app.verification.verifiers.csrf_verifier import CsrfVerifier
from app.verification.verifiers.lfi_verifier import LfiVerifier
from app.verification.verifiers.open_redirect_verifier import OpenRedirectVerifier
from app.verification.verifiers.crlf_verifier import CrlfVerifier
from app.harness.target_health import TargetHealthChecker
from app.harness.container_recovery import ContainerRecovery
from app.config import settings

logger = logging.getLogger(__name__)

# Errors that plausibly mean "the target container fell over mid-verification"
# rather than "the tool decided FALSE_POSITIVE" -- these are the ones worth
# triggering a container restart + one bounded retry for (spec §7).
_RECOVERABLE_ERROR_HINTS = (
    "timed out", "timeout", "connection refused", "connection reset",
    "connection aborted", "unreachable", "max retries exceeded",
    "remotedisconnected", "broken pipe",
)


def _target_service_for(target_url: str) -> Optional[str]:
    """Resolves target_url to a docker-compose service name via
    settings.TARGET_SERVICE_MAP (matched by scheme://host[:port])."""
    try:
        parsed = urlparse(target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        return None
    return settings.TARGET_SERVICE_MAP.get(base)


class VerificationOrchestrator:
    # Registries mapping standardized vulnerability types to their verifier classes
    VERIFIER_REGISTRY: Dict[str, Type[BaseVerifier]] = {
        "SQL_INJECTION": SqliVerifier,
        "XSS": XssVerifier,
        "CSRF": CsrfVerifier,
        "LFI": LfiVerifier,
        "OPEN_REDIRECT": OpenRedirectVerifier,
        "CRLF_INJECTION": CrlfVerifier,
    }

    @classmethod
    def execute_verification(
        cls, request: VerificationRequestModel, db: Session, mode: str = None, _retry: bool = False
    ) -> VerificationResultModel:
        """
        Routes the normalized VerificationRequest to the registered verifier class.
        Returns a VerificationResultModel.

        `_retry` is set internally when this call is itself the one bounded
        retry issued after a container recovery (spec §7) -- it prevents a
        target that never comes back up from causing an infinite
        crash -> restart -> crash loop.
        """
        vuln_type = request.vulnerability_type
        
        if vuln_type not in cls.VERIFIER_REGISTRY:
            # Return Unverifiable result if verifier is missing
            return VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=vuln_type,
                status="UNVERIFIABLE",
                verifier="VerificationOrchestrator",
                tool_used="None",
                evidence={"reason": f"No verifier registered for type: {vuln_type}"},
                request_summary="",
                response_summary="",
                confidence="Low",
                reason=f"Verifier type '{vuln_type}' is unsupported.",
                execution_time=0.0,
                errors=f"Routing failure: Unsupported vulnerability class '{vuln_type}'"
            )

        from app.streaming.live_console_manager import live_console_manager

        # Target alive-check (spec §3.2): a cheap HEAD/GET probe before
        # dispatching to any verifier. Without this, a dead target just
        # burns the full per-tool timeout for every finding in the batch.
        # Cached per-target for CACHE_TTL seconds so a batch of findings
        # against the same target only probes once.
        healthy, health_reason = TargetHealthChecker.check(request.target_url)
        if not healthy:
            live_console_manager.publish_event(
                finding_id=request.finding_id,
                tool="TargetHealthChecker",
                level="ERROR",
                stage="ALIVE_CHECK",
                message=f"[AliveCheck] Target unreachable, skipping verification: {health_reason}",
                verdict="UNVERIFIABLE"
            )
            return VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=vuln_type,
                status="UNVERIFIABLE",
                verifier="VerificationOrchestrator",
                tool_used="None",
                evidence={"reason": health_reason, "target_reachable": False, "alive_check": "FAILED"},
                request_summary=request.original_request or "",
                response_summary="",
                confidence="Low",
                reason=f"Target alive-check failed before dispatch: {health_reason}",
                execution_time=0.0,
                errors=health_reason
            )

        # Global scan-mode selector (spec §4): Safe / Intrusive / Checking /
        # Custom, set per target/engagement via PATCH
        # /api/targets/{id}/scan-mode. This is the app-wide default; an
        # explicit per-finding `mode` (the existing Lite/Full/Auto selector)
        # still overrides it for SQLi.
        from app.api.routes_targets import resolve_scan_mode_for_url
        scan_mode, _custom_profile = resolve_scan_mode_for_url(request.target_url, db)

        if scan_mode == "CHECKING":
            # Health/liveness-only: TargetHealthChecker above already proved
            # the target is up. No exploitation attempt of any kind.
            live_console_manager.publish_event(
                finding_id=request.finding_id,
                tool="VerificationOrchestrator",
                level="INFO",
                stage="CHECKING_MODE",
                message="[ScanMode=CHECKING] Target is alive; skipping exploitation per engagement scan-mode setting.",
                verdict="UNVERIFIABLE"
            )
            return VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=vuln_type,
                status="UNVERIFIABLE",
                verifier="VerificationOrchestrator",
                tool_used="None",
                evidence={"reason": "CHECKING scan mode: liveness-only, no exploitation attempted.", "target_reachable": True, "scan_mode": scan_mode},
                request_summary=request.original_request or "",
                response_summary="",
                confidence="Low",
                reason="Engagement scan mode is CHECKING (health-check only); exploitation was intentionally skipped.",
                execution_time=0.0,
                errors=None
            )

        # Initialize verifier instance dynamically
        verifier_class = cls.VERIFIER_REGISTRY[vuln_type]
        verifier_instance = verifier_class()

        # SAFE -> LITE, INTRUSIVE -> FULL, CUSTOM -> AUTO (auto-escalate)
        # only when the caller didn't already pick an explicit per-finding
        # mode; SQLi is the only verifier with tunable intensity today.
        if mode is None and vuln_type == "SQL_INJECTION":
            mode = {"SAFE": "LITE", "INTRUSIVE": "FULL", "CUSTOM": "AUTO"}.get(scan_mode)

        try:
            if vuln_type == "SQL_INJECTION":
                res_model = verifier_instance.verify(request, db, mode=mode)
            else:
                res_model = verifier_instance.verify(request, db)

            live_console_manager.publish_event(
                finding_id=request.finding_id,
                tool=res_model.tool_used or "Verifier",
                level="INFO",
                stage="EVIDENCE",
                message=f"[Evidence] Verification complete. Evidence collected.",
                verdict=res_model.status
            )

            live_console_manager.publish_event(
                finding_id=request.finding_id,
                tool=res_model.tool_used or "Verifier",
                level="INFO",
                stage="COMPLETED",
                message=f"[RuleEngine] Classification complete. Final Verdict: {res_model.status}",
                verdict=res_model.status
            )

            return res_model
        except Exception as e:
            err_str = str(e)
            is_recoverable = any(hint in err_str.lower() for hint in _RECOVERABLE_ERROR_HINTS)
            service = _target_service_for(request.target_url) if is_recoverable else None

            live_console_manager.publish_event(
                finding_id=request.finding_id,
                tool="Verifier",
                level="ERROR",
                stage="COMPLETED" if not (is_recoverable and service and not _retry) else "RECOVERY",
                message=f"[RuleEngine] Verification crashed: {err_str}",
                verdict="UNVERIFIABLE"
            )

            # Container auto-reset on verifier timeout/target crash (spec §7).
            # Only attempted once per finding (guarded by `_retry`) so a
            # genuinely-dead target doesn't loop forever.
            if is_recoverable and service and not _retry:
                recovery = cls._recover_and_requeue(request, service, err_str)
                if recovery.get("success"):
                    TargetHealthChecker.clear_cache(request.target_url)
                    live_console_manager.publish_event(
                        finding_id=request.finding_id,
                        tool="ContainerRecovery",
                        level="INFO",
                        stage="REQUEUE",
                        message=f"[ContainerRecovery] '{service}' restarted successfully; requeuing finding for one retry.",
                    )
                    return cls.execute_verification(request, db, mode=mode, _retry=True)
                else:
                    live_console_manager.publish_event(
                        finding_id=request.finding_id,
                        tool="ContainerRecovery",
                        level="ERROR",
                        stage="COMPLETED",
                        message=f"[ContainerRecovery] Restart of '{service}' failed: {recovery.get('stderr') or recovery.get('error')}",
                        verdict="UNVERIFIABLE"
                    )

            # Handle unexpected verifier crashes gracefully (or a crash that
            # persisted through the one bounded recovery retry above).
            err_result = VerificationResultModel(
                finding_id=request.finding_id,
                vulnerability_type=vuln_type,
                status="UNVERIFIABLE",
                verifier=verifier_instance.__class__.__name__,
                tool_used="None",
                evidence={
                    "reason": f"Verifier exception occurred: {err_str}",
                    "container_recovery_attempted": bool(is_recoverable and service),
                },
                request_summary="",
                response_summary="",
                confidence="Low",
                reason=f"Verifier execution crashed: {err_str}",
                execution_time=0.0,
                errors=err_str
            )

            return err_result

    @classmethod
    def _recover_and_requeue(cls, request: VerificationRequestModel, service: str, reason: str) -> dict:
        """Runs ContainerRecovery.recover() (async) from this sync call site.

        execute_verification() is invoked synchronously today (FastAPI sync
        route handlers, background tasks, and the VerificationQueue worker
        all call it from a plain thread with no running event loop), so
        asyncio.run() is safe here -- there is nothing else on that thread's
        loop to conflict with.
        """
        try:
            return asyncio.run(ContainerRecovery().recover(service, reason))
        except Exception as e:
            logger.exception("Container recovery failed for service %s", service)
            return {"success": False, "service": service, "error": str(e)}
