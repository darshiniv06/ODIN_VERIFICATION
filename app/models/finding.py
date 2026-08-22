from sqlalchemy import Column, Integer, String, Text, DateTime, JSON
from datetime import datetime
from app.models.database import Base

class FindingModel(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(String(50), unique=True, index=True, nullable=False)
    scanner = Column(String(50), nullable=False)  # ZAP, Burp
    vulnerability_type = Column(String(50), index=True, nullable=False)  # SQL_INJECTION, XSS, CSRF
    title = Column(String(255), nullable=False)
    severity = Column(String(50), nullable=False)  # Critical, High, Medium, Low
    confidence = Column(String(50), nullable=False)  # High, Medium, Low
    url = Column(Text, nullable=False)
    method = Column(String(10), nullable=False, default="GET")
    parameter = Column(String(255), nullable=True)
    headers = Column(JSON, nullable=True)  # JSON-serialized HTTP headers
    cookies = Column(JSON, nullable=True)  # JSON-serialized cookies
    body = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    raw_finding = Column(JSON, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
