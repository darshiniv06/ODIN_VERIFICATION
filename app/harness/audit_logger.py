from datetime import datetime
from sqlalchemy.orm import Session
from app.models.execution_log import ExecutionLogModel

class AuditLogger:
    @staticmethod
    def log_execution(
        db: Session,
        finding_id: str,
        verifier: str,
        adapter: str,
        tool: str,
        target: str,
        start_time: datetime,
        status: str,
        error: str = None,
        result_status: str = None
    ) -> ExecutionLogModel:
        """
        Creates and persists an execution log entry in the database.
        """
        end_time = datetime.utcnow()
        execution_time = (end_time - start_time).total_seconds()

        log_entry = ExecutionLogModel(
            finding_id=finding_id,
            verifier=verifier,
            adapter=adapter,
            tool=tool,
            target=target,
            start_time=start_time,
            end_time=end_time,
            execution_time=execution_time,
            status=status,
            error=error,
            result_status=result_status
        )

        db.add(log_entry)
        try:
            db.commit()
            db.refresh(log_entry)
        except Exception:
            db.rollback()
            # If DB write fails, print to standard output (do not crash)
            print(f"FAILED TO AUDIT LOG: {finding_id} {verifier} {tool} - {error}")
            
        return log_entry
