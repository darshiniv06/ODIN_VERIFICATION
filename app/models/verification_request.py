from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from datetime import datetime
from app.models.database import Base

class VerificationRequestModel(Base):
    __tablename__ = "verification_requests"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(String(50), index=True, nullable=False)
    vulnerability_type = Column(String(50), nullable=False)
    target_url = Column(Text, nullable=False)
    http_method = Column(String(10), nullable=False, default="GET")
    query_parameters = Column(JSON, nullable=True)  # Key-value dict
    body_parameters = Column(JSON, nullable=True)   # Key-value dict
    headers = Column(JSON, nullable=True)          # Key-value HTTP headers
    cookies = Column(JSON, nullable=True)          # Key-value cookies
    authentication_context = Column(JSON, nullable=True)
    original_request = Column(Text, nullable=True)
    scanner_evidence = Column(Text, nullable=True)
    verification_metadata = Column(JSON, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
