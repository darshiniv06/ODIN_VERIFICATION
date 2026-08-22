from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.models.database import get_db
from app.models.privacy_audit_log import PrivacyAuditLogModel

router = APIRouter(prefix="/privacy", tags=["privacy"])


@router.get("/audit")
def list_privacy_audit_log(db: Session = Depends(get_db)):
    """
    Hackathon novelty #3 -- lists every redacted payload actually sent to
    the LLM, most recent first. This is the raw evidence backing the
    "zero-exfiltration" claim: nothing here is asserted, it's the literal
    JSON (post-sanitize_data()) that left the process for each finding.
    """
    entries = (
        db.query(PrivacyAuditLogModel)
        .order_by(PrivacyAuditLogModel.created_at.desc())
        .limit(500)
        .all()
    )
    return [
        {
            "id": e.id,
            "finding_id": e.finding_id,
            "vulnerability_type": e.vulnerability_type,
            "source": e.source,
            "provider": e.provider,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in entries
    ]


@router.get("/audit/{finding_id}")
def get_privacy_audit_for_finding(finding_id: str, db: Session = Depends(get_db)):
    """Full redacted payload(s) sent to the LLM for a single finding."""
    entries = (
        db.query(PrivacyAuditLogModel)
        .filter(PrivacyAuditLogModel.finding_id == finding_id)
        .order_by(PrivacyAuditLogModel.created_at.desc())
        .all()
    )
    if not entries:
        raise HTTPException(status_code=404, detail=f"No privacy audit entries found for finding {finding_id}")
    return [
        {
            "id": e.id,
            "finding_id": e.finding_id,
            "vulnerability_type": e.vulnerability_type,
            "source": e.source,
            "provider": e.provider,
            "redacted_payload": e.redacted_payload,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in entries
    ]
