from sqlalchemy import Column, String, Boolean, DateTime, JSON
from datetime import datetime, timezone
import uuid
from app.models.database import Base

class TargetModel(Base):
    __tablename__ = "targets"

    target_id = Column(String, primary_key=True, index=True)
    name = Column(String, nullable=False)
    url = Column(String, nullable=False)
    target_type = Column(String, default="LOCAL")  # LOCAL or REMOTE
    authorization_confirmed = Column(Boolean, default=False)
    is_reachable = Column(Boolean, default=False)
    last_checked_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    # Global scan-mode selector (spec §4), persisted per engagement/target:
    #   SAFE       - low --risk/--level, no destructive payloads (maps to the
    #                SQLi verifier's existing LITE profile).
    #   INTRUSIVE  - full technique set, higher risk/level (maps to FULL).
    #   CHECKING   - health/liveness-only, no exploitation attempt at all.
    #   CUSTOM     - user-defined risk/level/technique combination, stored in
    #                custom_scan_profile below.
    # This extends the per-finding Lite/Full/Auto selector (F-042) that
    # already exists app-wide as an engagement-level default; an explicit
    # per-finding `mode` query param on POST /verify/{id} still overrides it.
    scan_mode = Column(String, default="SAFE", nullable=False)
    custom_scan_profile = Column(JSON, nullable=True)  # {"technique": "...", "level": int, "risk": int} when scan_mode == CUSTOM

    @staticmethod
    def generate_id():
        return f"TGT-{uuid.uuid4().hex[:6].upper()}"
