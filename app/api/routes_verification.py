from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.models.database import get_db
from app.models.finding import FindingModel
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.models.execution_log import ExecutionLogModel
from app.orchestration.verification_orchestrator import VerificationOrchestrator
from app.ai.report_explainer import ReportExplainer
from app.ai.discrepancy_detector import DiscrepancyDetector
from app.ai.privacy_audit import record_llm_payload
import time
import logging

logger = logging.getLogger(__name__)


def _run_discrepancy_check(result_model, db: Session = None) -> None:
    """
    LLM discrepancy-detection (spec §9.3 / §11 item 8): an independent LLM
    read of the same evidence, diffed against the already-decided RuleEngine
    verdict. Cheap (one extra LLM call), never overrides `status` -- only
    sets needs_review so a human knows to take a second look. Failures here
    must never break the verification response, so this is best-effort.
    """
    try:
        detector = DiscrepancyDetector()
        evidence = result_model.evidence or {}
        check = detector.check(
            vulnerability_type=result_model.vulnerability_type,
            evidence=evidence,
            rule_engine_verdict={"verdict": result_model.status},
        )
        result_model.discrepancy = check
        result_model.needs_review = bool(check.get("flagged_for_review"))
        if db is not None:
            record_llm_payload(
                db=db,
                finding_id=result_model.finding_id,
                vulnerability_type=result_model.vulnerability_type,
                source="discrepancy_detector",
                provider=check.get("provider", "none"),
                payload={"vulnerability_type": result_model.vulnerability_type, "evidence": evidence},
            )
    except Exception as e:
        logger.warning(f"Discrepancy check failed for {result_model.finding_id}: {e}")
        result_model.discrepancy = {"error": str(e)}
        result_model.needs_review = False

from pydantic import BaseModel
from typing import Optional

class VerificationOptionsSchema(BaseModel):
    mode: Optional[str] = None  # LITE, FULL, AUTO

router = APIRouter(prefix="/verification", tags=["verification"])

from fastapi.responses import StreamingResponse
import json

@router.get("/stream/{finding_id}")
async def stream_verification_console(finding_id: str):
    """
    SSE stream providing real-time verification console events for a finding.
    Redacts secrets automatically for live frontend UI display.
    """
    from app.streaming.live_console_manager import live_console_manager

    async def event_generator():
        async for event in live_console_manager.subscribe(finding_id):
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no"
        }
    )

@router.post("/verify/{finding_id}")
def verify_finding(
    finding_id: str,
    mode: Optional[str] = None,
    options: Optional[VerificationOptionsSchema] = None,
    db: Session = Depends(get_db)
):
    selected_mode = mode or (options.mode if options else None)

    # 1. Fetch verification request
    request = db.query(VerificationRequestModel).filter(VerificationRequestModel.finding_id == finding_id).first()
    if not request:
        raise HTTPException(status_code=404, detail=f"No verification request found for finding {finding_id}")

    # 2. Delete existing result to avoid duplicates
    db.query(VerificationResultModel).filter(VerificationResultModel.finding_id == finding_id).delete()
    db.commit()

    # 3. Execute deterministic verification
    result_model = VerificationOrchestrator.execute_verification(request, db, mode=selected_mode)

    # 4. Generate Deterministic Structured Verification Report
    from app.reporting.evidence_report_generator import EvidenceReportGenerator
    scanner_name = None
    finding_obj = db.query(FindingModel).filter(FindingModel.finding_id == finding_id).first()
    if finding_obj:
        scanner_name = finding_obj.scanner

    report_dict = EvidenceReportGenerator.generate_report(
        request=request,
        evidence=result_model.evidence or {},
        verdict=result_model.status,
        scanner_name=scanner_name
    )
    result_model.verification_report = report_dict

    # 5. Generate AI explanation
    explainer = ReportExplainer()
    try:
        res_dict = {
            "vulnerability_type": result_model.vulnerability_type,
            "status": result_model.status,
            "verifier": result_model.verifier,
            "tool_used": result_model.tool_used,
            "reason": result_model.reason,
            "evidence": result_model.evidence,
            "errors": result_model.errors
        }
        ai_explanation = explainer.explain_result(res_dict, report_data=report_dict)
        result_model.ai_explanation = ai_explanation
        record_llm_payload(
            db=db,
            finding_id=result_model.finding_id,
            vulnerability_type=result_model.vulnerability_type,
            source="report_explainer",
            provider=getattr(explainer, "provider", "none") if getattr(explainer, "client_available", False) else "none",
            payload={"result": res_dict, "report_data": report_dict},
        )
    except Exception as e:
        result_model.ai_explanation = f"AI explainer failed: {str(e)}"

    # 5b. LLM discrepancy check -- independent second opinion, flags
    # needs_review on disagreement. Never changes result_model.status.
    _run_discrepancy_check(result_model, db=db)

    # 6. Persist and return result
    db.add(result_model)
    try:
        db.commit()
        db.refresh(result_model)
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to persist result: {str(e)}")

    return result_model

async def _run_one_queued_verification(job) -> None:
    """
    Handler invoked by the VerificationQueue worker pool for a single job.
    Runs in its own DB session (SQLAlchemy sessions aren't thread/task-safe
    to share) and offloads the blocking orchestrator call to a worker thread
    via asyncio.to_thread so it doesn't stall the event loop / other queue
    workers running concurrently on different targets or vuln classes.
    """
    from app.models.database import SessionLocal
    import asyncio as _asyncio

    inner_db = SessionLocal()
    try:
        result_model = await _asyncio.to_thread(
            VerificationOrchestrator.execute_verification, job.request, inner_db
        )
        explainer = ReportExplainer()
        res_dict = {
            "vulnerability_type": result_model.vulnerability_type,
            "status": result_model.status,
            "verifier": result_model.verifier,
            "tool_used": result_model.tool_used,
            "reason": result_model.reason,
            "evidence": result_model.evidence,
            "errors": result_model.errors
        }
        result_model.ai_explanation = await _asyncio.to_thread(explainer.explain_result, res_dict)
        await _asyncio.to_thread(
            record_llm_payload,
            inner_db,
            result_model.finding_id,
            result_model.vulnerability_type,
            "report_explainer",
            getattr(explainer, "provider", "none") if getattr(explainer, "client_available", False) else "none",
            {"result": res_dict},
        )
        await _asyncio.to_thread(_run_discrepancy_check, result_model, inner_db)
        inner_db.add(result_model)
        inner_db.commit()
    finally:
        inner_db.close()


@router.post("/verify-all")
async def verify_all_findings(db: Session = Depends(get_db)):
    """
    Dispatches every unverified finding into the shared VerificationQueue
    (bounded worker pool, parallel across vulnerability classes, serialized
    per target within a class -- spec §5) and returns immediately; progress
    is visible via GET /api/verification/queue.
    """
    from app.orchestration.verification_queue import verification_queue, VerificationJob

    results_ids = [r.finding_id for r in db.query(VerificationResultModel.finding_id).all()]
    pending_requests = db.query(VerificationRequestModel).filter(
        ~VerificationRequestModel.finding_id.in_(results_ids)
    ).all()

    if not pending_requests:
        return {"message": "All findings are already verified. No pending tasks."}

    verification_queue.set_handler(_run_one_queued_verification)
    for req in pending_requests:
        await verification_queue.submit(
            VerificationJob(
                finding_id=req.finding_id,
                vulnerability_type=req.vulnerability_type,
                request=req,
            )
        )

    return {"message": f"Started bulk verification for {len(pending_requests)} findings in the background."}

@router.get("/queue")
def get_verification_queue(db: Session = Depends(get_db)):
    """
    Returns lists of findings with their verification status. Findings
    actively tracked by the in-memory VerificationQueue (queued this
    process) report their live QUEUED/RUNNING/DONE/FAILED state; anything
    else falls back to whether a VerificationResultModel exists yet.
    """
    from app.orchestration.verification_queue import verification_queue

    live_status_map = {j["finding_id"]: j["status"] for j in verification_queue.snapshot()}

    findings = db.query(FindingModel).all()
    results = db.query(VerificationResultModel).all()

    result_map = {r.finding_id: r for r in results}

    def _infer_verifier_tool(vuln_type: str):
        if vuln_type == "SQL_INJECTION":
            return "SqliVerifier", "SQLMap"
        elif vuln_type == "XSS":
            return "XssVerifier", "Dalfox"
        elif vuln_type == "CSRF":
            return "CsrfVerifier", "Wapiti"
        elif vuln_type == "LFI":
            return "LfiVerifier", "Loxs"
        elif vuln_type == "OPEN_REDIRECT":
            return "OpenRedirectVerifier", "Loxs"
        elif vuln_type == "CRLF_INJECTION":
            return "CrlfVerifier", "Loxs"
        return "CustomVerifier", "Custom"

    queue = []
    for f in findings:
        res = result_map.get(f.finding_id)
        live_status = live_status_map.get(f.finding_id)
        if live_status in ("QUEUED", "RUNNING"):
            status = "In Progress" if live_status == "RUNNING" else "Queued"
            verifier, tool = _infer_verifier_tool(f.vulnerability_type)
        elif res:
            status = "Completed"
            verifier = res.verifier
            tool = res.tool_used
        else:
            status = "Queued"
            verifier, tool = _infer_verifier_tool(f.vulnerability_type)

        queue.append({
            "finding_id": f.finding_id,
            "title": f.title,
            "vulnerability_type": f.vulnerability_type,
            "verifier": verifier,
            "tool": tool,
            "status": status
        })
        
    return queue

@router.get("/logs")
def get_execution_logs(db: Session = Depends(get_db)):
    return db.query(ExecutionLogModel).order_by(ExecutionLogModel.timestamp.desc()).all()
