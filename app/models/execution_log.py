from sqlalchemy import Column, Integer, String, Text, DateTime, Float
from datetime import datetime
from app.models.database import Base

class ExecutionLogModel(Base):
    __tablename__ = "execution_logs"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(String(50), index=True, nullable=False)
    verifier = Column(String(100), nullable=False)
    adapter = Column(String(100), nullable=False)
    tool = Column(String(100), nullable=False)
    target = Column(Text, nullable=False)
    start_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=False)
    execution_time = Column(Float, nullable=False)
    status = Column(String(50), nullable=False)  # SUCCESS, FAILED, TIMEOUT
    error = Column(Text, nullable=True)
    result_status = Column(String(50), nullable=True) # TP, FP, UNVERIFIABLE
    timestamp = Column(DateTime, default=datetime.utcnow)
