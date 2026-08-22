"""
Hackathon novelty #3 -- redaction/privacy audit log ("what the AI saw").

The core architecture principle (PROJECT_SPEC §2) is that the LLM only ever
*explains* an already-decided verdict or offers a second opinion on
evidence -- it never gets secrets it doesn't need. This module makes that
claim auditable: every time report_explainer.py or discrepancy_detector.py
is about to call an LLM, the caller (routes_verification.py) builds the
exact payload being sent and passes it here. It's redacted with the same
`sanitize_data()` used for the live console stream and persisted so a
reviewer can open /api/privacy/audit/{finding_id} and see precisely what
left the process -- not just take the zero-exfiltration claim on faith.

Best-effort by design: a failure here must never break verification.
"""
import logging
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


def record_llm_payload(
    db: Session,
    finding_id: str,
    vulnerability_type: Optional[str],
    source: str,
    provider: str,
    payload: Dict[str, Any],
) -> None:
    """Redacts `payload` and persists it as a PrivacyAuditLogModel row.

    Swallows all exceptions -- this is an audit/transparency feature, not a
    verification-path dependency.
    """
    try:
        from app.streaming.live_console_manager import sanitize_data
        from app.models.privacy_audit_log import PrivacyAuditLogModel

        redacted = sanitize_data(payload)
        entry = PrivacyAuditLogModel(
            finding_id=finding_id,
            vulnerability_type=vulnerability_type,
            source=source,
            provider=provider,
            redacted_payload=redacted,
        )
        db.add(entry)
        db.commit()
    except Exception as e:
        logger.warning(f"Privacy audit logging failed for {finding_id} ({source}): {e}")
        try:
            db.rollback()
        except Exception:
            pass
