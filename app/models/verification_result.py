from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, Float, Boolean
from datetime import datetime
from app.models.database import Base

class VerificationResultModel(Base):
    __tablename__ = "verification_results"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(String(50), index=True, nullable=False)
    vulnerability_type = Column(String(50), nullable=False)
    status = Column(String(50), nullable=False)  # TRUE_POSITIVE, FALSE_POSITIVE, UNVERIFIABLE
    verifier = Column(String(100), nullable=False)
    tool_used = Column(String(100), nullable=False)
    evidence = Column(JSON, nullable=True)  # Structured evidence details
    request_summary = Column(Text, nullable=True)  # Replayed requests text
    response_summary = Column(Text, nullable=True) # Replayed responses text
    confidence = Column(String(50), nullable=False)  # High, Medium, Low
    reason = Column(Text, nullable=False)
    execution_time = Column(Float, nullable=False)  # Time in seconds
    errors = Column(Text, nullable=True)
    raw_tool_result = Column(JSON, nullable=True)  # Store original tool raw outputs
    raw_tool_log = Column(Text, nullable=True)  # Full captured/streamed subprocess log (sanitized), permanent audit trail
    verification_report = Column(JSON, nullable=True)  # Structured evidence explanation report
    ai_explanation = Column(Text, nullable=True)

    # LLM discrepancy-detection (spec §9.3 / §11 item 8): an independent LLM
    # read of the same evidence, diffed against the RuleEngine verdict. Never
    # overrides `status` -- only flags cases worth a human's attention.
    needs_review = Column(Boolean, default=False, nullable=False)
    discrepancy = Column(JSON, nullable=True)  # DiscrepancyDetector.check() output

    timestamp = Column(DateTime, default=datetime.utcnow)
