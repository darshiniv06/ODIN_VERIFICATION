import urllib.parse
import requests
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import List, Optional

from app.models.database import get_db
from app.models.target import TargetModel
from app.models.target_schema import TargetCreateSchema, TargetResponseSchema, TargetSelectSchema, ScanModeUpdateSchema

router = APIRouter(prefix="/targets", tags=["targets"])

# In-memory target selection state
_ACTIVE_TARGET_ID: Optional[str] = None

def validate_target_url(raw_url: str) -> str:
    """
    Validates target URL syntax and protocol.
    Enforces HTTP / HTTPS schemes only.
    Automatically prepends http:// if scheme is missing.
    Rejects malformed URLs and unsupported protocols (file://, ftp://, etc.).
    """
    if not raw_url or not isinstance(raw_url, str):
        raise HTTPException(status_code=400, detail="Target URL must be a non-empty string.")

    cleaned_url = raw_url.strip()
    if not cleaned_url.startswith("http://") and not cleaned_url.startswith("https://"):
        if "://" in cleaned_url:
            scheme = cleaned_url.split("://")[0].lower()
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported protocol scheme '{scheme}'. Only HTTP and HTTPS target URLs are allowed."
            )
        cleaned_url = f"http://{cleaned_url}"

    try:
        parsed = urllib.parse.urlparse(cleaned_url)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid URL syntax: {str(e)}")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ["http", "https"]:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported protocol scheme '{scheme}'. Only HTTP and HTTPS target URLs are allowed."
        )

    if not parsed.netloc and not parsed.hostname:
        raise HTTPException(status_code=400, detail="Target URL is missing a valid hostname or netloc.")

    return cleaned_url

def probe_target_reachability(url: str, timeout: int = 5) -> bool:
    """
    Performs a lightweight reachability probe (HEAD or GET) with a 5s timeout.
    Does NOT run security scans or vulnerability probes.
    """
    try:
        resp = requests.head(url, timeout=timeout, allow_redirects=True, headers={"User-Agent": "VulnVerify-TargetProbe/1.0"})
        if resp.status_code < 500:
            return True
    except Exception:
        pass

    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=True, headers={"User-Agent": "VulnVerify-TargetProbe/1.0"}, stream=True)
        return resp.status_code < 500
    except Exception:
        return False

@router.get("", response_model=List[TargetResponseSchema])
def list_targets(db: Session = Depends(get_db)):
    """Returns all registered target endpoints."""
    return db.query(TargetModel).order_by(TargetModel.created_at.desc()).all()

@router.post("", response_model=TargetResponseSchema)
def create_target(payload: TargetCreateSchema, db: Session = Depends(get_db)):
    """
    Validates URL syntax & protocol, checks explicit authorization acknowledgement,
    probes reachability, and persists target.
    """
    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Explicit authorization confirmation is required before adding a testing target."
        )

    clean_url = validate_target_url(payload.url)
    target_type = payload.target_type.upper()
    if target_type not in ["LOCAL", "REMOTE"]:
        target_type = "LOCAL"

    is_reachable = probe_target_reachability(clean_url)
    now = datetime.now(timezone.utc)

    target_obj = TargetModel(
        target_id=TargetModel.generate_id(),
        name=payload.name.strip(),
        url=clean_url,
        target_type=target_type,
        authorization_confirmed=True,
        is_reachable=is_reachable,
        last_checked_at=now,
        created_at=now
    )

    db.add(target_obj)
    db.commit()
    db.refresh(target_obj)

    global _ACTIVE_TARGET_ID
    if _ACTIVE_TARGET_ID is None:
        _ACTIVE_TARGET_ID = target_obj.target_id

    return target_obj

@router.get("/{target_id}", response_model=TargetResponseSchema)
def get_target_detail(target_id: str, db: Session = Depends(get_db)):
    """Returns a target by target_id."""
    target = db.query(TargetModel).filter(TargetModel.target_id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail=f"Target {target_id} not found.")
    return target

@router.post("/{target_id}/check-reachability", response_model=TargetResponseSchema)
def check_target_reachability(target_id: str, db: Session = Depends(get_db)):
    """Performs an on-demand reachability check for a target."""
    target = db.query(TargetModel).filter(TargetModel.target_id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail=f"Target {target_id} not found.")

    is_reachable = probe_target_reachability(target.url)
    target.is_reachable = is_reachable
    target.last_checked_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(target)
    return target

@router.patch("/{target_id}/scan-mode", response_model=TargetResponseSchema)
def set_target_scan_mode(target_id: str, payload: ScanModeUpdateSchema, db: Session = Depends(get_db)):
    """
    Sets the global scan-mode (Safe/Intrusive/Checking/Custom, spec §4) for
    this target/engagement. This is the app-wide default every verification
    against this target's URL uses; an explicit `mode` on
    POST /api/verification/verify/{id} (the existing per-finding Lite/Full/
    Auto selector) still overrides it for that one finding.
    """
    target = db.query(TargetModel).filter(TargetModel.target_id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail=f"Target {target_id} not found.")

    if payload.scan_mode == "CUSTOM" and not payload.custom_scan_profile:
        raise HTTPException(
            status_code=400,
            detail="custom_scan_profile ({'technique','level','risk'}) is required when scan_mode=CUSTOM."
        )

    target.scan_mode = payload.scan_mode
    target.custom_scan_profile = payload.custom_scan_profile if payload.scan_mode == "CUSTOM" else None
    db.commit()
    db.refresh(target)
    return target


def resolve_scan_mode_for_url(url: str, db: Session):
    """
    Looks up the global scan_mode for whichever registered target's URL
    matches (by hostname:port) the given verification target_url. Used by
    VerificationOrchestrator so per-finding verification honors the
    engagement-level Safe/Intrusive/Checking/Custom selector.
    Returns (scan_mode: str, custom_scan_profile: dict|None); defaults to
    ("SAFE", None) if the URL isn't a registered target.
    """
    try:
        host = urllib.parse.urlparse(url).netloc.lower()
    except Exception:
        return "SAFE", None

    if not host:
        return "SAFE", None

    targets = db.query(TargetModel).all()
    for t in targets:
        try:
            t_host = urllib.parse.urlparse(t.url).netloc.lower()
        except Exception:
            continue
        if t_host == host:
            return (t.scan_mode or "SAFE"), t.custom_scan_profile

    return "SAFE", None


@router.delete("/{target_id}")
def delete_target(target_id: str, db: Session = Depends(get_db)):
    """Deletes a target."""
    target = db.query(TargetModel).filter(TargetModel.target_id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail=f"Target {target_id} not found.")

    db.delete(target)
    db.commit()

    global _ACTIVE_TARGET_ID
    if _ACTIVE_TARGET_ID == target_id:
        _ACTIVE_TARGET_ID = None

    return {"message": f"Target {target_id} deleted."}

@router.post("/select")
def select_target(payload: TargetSelectSchema, db: Session = Depends(get_db)):
    """Sets the active target context for verification operations."""
    target = db.query(TargetModel).filter(TargetModel.target_id == payload.target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail=f"Target {payload.target_id} not found.")

    global _ACTIVE_TARGET_ID
    _ACTIVE_TARGET_ID = target.target_id
    return {
        "message": f"Selected target {target.name} ({target.url})",
        "target": target
    }

@router.get("/selected/current")
def get_selected_target(db: Session = Depends(get_db)):
    """Returns the currently selected active target or default local target."""
    global _ACTIVE_TARGET_ID
    if _ACTIVE_TARGET_ID:
        target = db.query(TargetModel).filter(TargetModel.target_id == _ACTIVE_TARGET_ID).first()
        if target:
            return {"selected": True, "target": target}

    # Fallback to first available target or default local
    first_target = db.query(TargetModel).order_by(TargetModel.created_at.asc()).first()
    if first_target:
        _ACTIVE_TARGET_ID = first_target.target_id
        return {"selected": True, "target": first_target}

    # No target has actually been registered/selected yet. This USED to
    # default to "Local Juice Shop Target" at 127.0.0.1:3000 -- a plausible-
    # looking but entirely made-up placeholder that had nothing to do with
    # which host individual findings are actually verified against (each
    # finding/VerificationRequest carries its own target_url, e.g. DVWA at
    # http://dvwa/... or http://localhost:4280/..., independent of this
    # banner). That made the "Active Target Context" banner on the Targets
    # page actively misleading -- it kept claiming Juice Shop was the
    # active target while every finding underneath it was clearly testing
    # DVWA. Now it says plainly that nothing is registered instead of
    # guessing a specific app.
    return {
        "selected": False,
        "target": {
            "target_id": "NONE",
            "name": "No target registered",
            "url": "-- add a target below, or upload findings (each finding carries its own target URL) --",
            "target_type": "NONE",
            "authorization_confirmed": False,
            "is_reachable": False
        }
    }
