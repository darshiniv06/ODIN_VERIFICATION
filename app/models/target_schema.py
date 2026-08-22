from pydantic import BaseModel, Field, field_validator
from typing import Optional, Dict, Any
from datetime import datetime

SCAN_MODES = ("SAFE", "INTRUSIVE", "CHECKING", "CUSTOM")

class TargetCreateSchema(BaseModel):
    name: str = Field(..., min_length=1, description="Friendly name for the target application")
    url: str = Field(..., description="Target URL (must be valid http:// or https://)")
    target_type: str = Field("LOCAL", description="Target environment type: LOCAL or REMOTE")
    authorization_confirmed: bool = Field(False, description="Explicit authorization confirmation")

class TargetResponseSchema(BaseModel):
    target_id: str
    name: str
    url: str
    target_type: str
    authorization_confirmed: bool
    is_reachable: bool
    last_checked_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    scan_mode: str = "SAFE"
    custom_scan_profile: Optional[Dict[str, Any]] = None

    class Config:
        from_attributes = True

class TargetSelectSchema(BaseModel):
    target_id: str

class ScanModeUpdateSchema(BaseModel):
    """Global scan-mode selector (spec §4): Safe / Intrusive / Checking / Custom."""
    scan_mode: str = Field(..., description="One of SAFE, INTRUSIVE, CHECKING, CUSTOM")
    custom_scan_profile: Optional[Dict[str, Any]] = Field(
        None, description="Required when scan_mode=CUSTOM: {'technique': str, 'level': int, 'risk': int}"
    )

    @field_validator("scan_mode")
    @classmethod
    def _validate_mode(cls, v: str) -> str:
        v_upper = (v or "").upper()
        if v_upper not in SCAN_MODES:
            raise ValueError(f"scan_mode must be one of {SCAN_MODES}")
        return v_upper
