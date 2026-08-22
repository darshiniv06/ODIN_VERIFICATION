from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File
from sqlalchemy.orm import Session
from typing import List, Optional
from app.models.database import get_db
from app.models.finding import FindingModel
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.normalization.normalizer import Normalizer
from app.ingestion.zap_parser import ZapParser
from app.ingestion.burp_parser import BurpParser
from app.ai.finding_analyzer import FindingAnalyzer
from pydantic import BaseModel

router = APIRouter(prefix="/findings", tags=["findings"])

class FindingResponseSchema(BaseModel):
    finding_id: str
    scanner: str
    vulnerability_type: str
    title: str
    severity: str
    confidence: str
    url: str
    method: str
    parameter: Optional[str] = ""
    evidence: Optional[str] = ""

    class Config:
        from_attributes = True

@router.get("", response_model=List[FindingResponseSchema])
def get_findings(
    scanner: Optional[str] = Query(None),
    vuln_type: Optional[str] = Query(None, alias="type"),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    query = db.query(FindingModel)

    if scanner:
        query = query.filter(FindingModel.scanner == scanner)
    if vuln_type:
        query = query.filter(FindingModel.vulnerability_type == vuln_type)
    if severity:
        query = query.filter(FindingModel.severity == severity)

    findings = query.all()

    # Filter by verification status if requested (which is stored in verification_results)
    if status:
        filtered_findings = []
        for f in findings:
            res = db.query(VerificationResultModel).filter(VerificationResultModel.finding_id == f.finding_id).first()
            if status == "PENDING" and not res:
                filtered_findings.append(f)
            elif res and res.status == status:
                filtered_findings.append(f)
        return filtered_findings

    return findings

@router.get("/analysis/root-cause-clusters")
def get_root_cause_clusters(db: Session = Depends(get_db)):
    """
    Root-cause correlation (spec §9.5 / §11 item 12): clusters findings that
    trace to the same underlying input handler (same URL path + parameter)
    across vulnerability classes -- e.g. one unsanitized field flagged as
    both SQLi and XSS by the scanner is one bug, not two. Deterministic
    grouping; LLM only narrates a one-line hypothesis per cluster.
    """
    findings = db.query(FindingModel).all()
    analyzer = FindingAnalyzer()
    return {"clusters": analyzer.correlate_root_causes(findings)}

@router.get("/{finding_id}")
def get_finding_detail(finding_id: str, db: Session = Depends(get_db)):
    finding = db.query(FindingModel).filter(FindingModel.finding_id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    
    # Include original request structure
    req = db.query(VerificationRequestModel).filter(VerificationRequestModel.finding_id == finding_id).first()
    
    return {
        "finding": finding,
        "original_request": req.original_request if req else "N/A"
    }

@router.delete("/{finding_id}")
def delete_finding(finding_id: str, db: Session = Depends(get_db)):
    finding = db.query(FindingModel).filter(FindingModel.finding_id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    
    db.query(VerificationResultModel).filter(VerificationResultModel.finding_id == finding_id).delete()
    db.query(VerificationRequestModel).filter(VerificationRequestModel.finding_id == finding_id).delete()
    db.query(FindingModel).filter(FindingModel.finding_id == finding_id).delete()
    db.commit()

    return {"message": f"Finding {finding_id} permanently deleted."}

@router.delete("")
def delete_all_findings(db: Session = Depends(get_db)):
    deleted_results = db.query(VerificationResultModel).delete()
    deleted_requests = db.query(VerificationRequestModel).delete()
    deleted_findings = db.query(FindingModel).delete()
    db.commit()

    return {
        "message": "All findings permanently deleted from database.",
        "count": deleted_findings
    }

@router.post("/upload")
async def upload_scanner_file(
    scanner_type: str = Query(..., description="ZAP, Burp, or Text"),
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    contents = await file.read()
    raw_content = contents.decode("utf-8", errors="ignore")
    
    # 1. Parse findings (auto-detect format from content layout first)
    raw_findings = []
    content_lower = raw_content.lower()
    
    if "<issues" in content_lower or "burpversion" in content_lower or "<issue>" in content_lower:
        parser = BurpParser()
        raw_findings = parser.parse(raw_content)
    elif "<owaspzapreport" in content_lower or "<alertitem>" in content_lower:
        parser = ZapParser()
        raw_findings = parser.parse(raw_content)
    elif scanner_type.upper() == "ZAP":
        parser = ZapParser()
        raw_findings = parser.parse(raw_content)
    elif scanner_type.upper() == "BURP":
        parser = BurpParser()
        raw_findings = parser.parse(raw_content)
    elif scanner_type.upper() == "TEXT":
        # If the "text" is actually structured JSON -- a single flat finding
        # object OR an array of them -- parse it the same way ZAP's flat-JSON
        # input is parsed (ZapParser already handles both shapes and returns
        # every item in an array). Previously this branch always called
        # FindingAnalyzer.analyze_raw_text(), which only ever returns ONE
        # finding dict by design (it's built for a single pasted free-text
        # note) -- so uploading an array of 8 findings via "Text" mode
        # silently collapsed down to 1 finding. Only fall through to the
        # free-text/LLM analyzer when the content genuinely isn't JSON.
        raw_findings = []
        stripped = raw_content.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                raw_findings = ZapParser().parse(raw_content)
            except Exception:
                raw_findings = []
        if not raw_findings:
            analyzer = FindingAnalyzer()
            parsed_dict = analyzer.analyze_raw_text(raw_content)
            raw_findings = [parsed_dict]
    else:
        raise HTTPException(status_code=400, detail="Invalid scanner type. Choose ZAP, Burp, or Text.")

    if not raw_findings:
        raise HTTPException(status_code=400, detail="No findings could be parsed from the file.")

    # Get latest serial number
    max_id = db.query(FindingModel).order_by(FindingModel.id.desc()).first()
    serial = (max_id.id + 1) if max_id else 1

    ingested_findings = []
    for raw_f in raw_findings:
        # If finding_id is explicitly provided, clean up any existing records
        target_id = raw_f.get("finding_id")
        if target_id:
            db.query(VerificationResultModel).filter(VerificationResultModel.finding_id == target_id).delete()
            db.query(VerificationRequestModel).filter(VerificationRequestModel.finding_id == target_id).delete()
            db.query(FindingModel).filter(FindingModel.finding_id == target_id).delete()
            db.flush()

        # Normalize finding
        finding_obj = Normalizer.normalize_finding(raw_f, serial)
        db.add(finding_obj)
        db.flush() # Populate finding_obj.id / verification request linking

        # Create VerificationRequest
        req_obj = Normalizer.create_verification_request(finding_obj)
        db.add(req_obj)
        
        ingested_findings.append(finding_obj.finding_id)
        serial += 1

    try:
        db.commit()
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Database ingest failed: {str(e)}")

    return {"message": f"Successfully ingested {len(ingested_findings)} findings.", "ids": ingested_findings}
