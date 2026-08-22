from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from datetime import datetime
from app.models.database import Base


class PrivacyAuditLogModel(Base):
    """
    Hackathon novelty #3 -- zero-exfiltration audit log. Records the exact,
    already-redacted JSON payload sent to the LLM (Ollama/Gemini) for a
    given finding, so the "we never leak secrets to the AI" claim is
    provable from stored evidence rather than merely asserted. Reuses the
    same `sanitize_data()` redaction pass already used for the live console
    SSE stream (app/streaming/live_console_manager.py) so there is exactly
    one redaction implementation to keep correct, not two.
    """
    __tablename__ = "privacy_audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(String(50), index=True, nullable=False)
    vulnerability_type = Column(String(50), nullable=True)
    source = Column(String(50), nullable=False)  # "report_explainer" | "discrepancy_detector"
    provider = Column(String(20), nullable=True)  # "ollama" | "gemini" | "none"
    redacted_payload = Column(JSON, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
