import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.database import get_db
from app.core.models import (
    AuditEvent,
    EvidenceItem,
    RiskIndicator,
    Scan,
    ScanInput,
    ScanResult,
    ThreatIntelligenceCheck,
    UploadedArtifact,
    User,
)
from app.core.rate_limit import get_client_ip, scan_limiter
from app.core.security import get_current_user, redact_sensitive_text
from app.engine.orchestrator import run_scam_analysis
from app.engine.schemas import ScanResultSchema
from app.services.document_engine import extract_text_from_upload, sanitize_filename, validate_file_bytes

router = APIRouter(prefix="/api/scans", tags=["scans"])
settings = get_settings()


class TextScanRequest(BaseModel):
    content: str = Field(min_length=1, max_length=25000)
    scan_type: str = Field(default="auto", pattern="^(auto|phishing|url|recruitment|email|fake_offer)$")


@router.post("/analyze", response_model=ScanResultSchema)
async def analyze_text_or_url(
    payload: TextScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan_limiter.check(f"scan:{current_user.id}:{get_client_ip(request)}")
    return await _execute_and_persist_scan(
        db=db,
        user=current_user,
        content=payload.content,
        requested_type=payload.scan_type,
        ip_address=get_client_ip(request),
    )


@router.post("/upload", response_model=ScanResultSchema)
async def analyze_uploaded_document(
    request: Request,
    file: UploadFile = File(...),
    scan_type: str = Form(default="recruitment"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan_limiter.check(f"upload:{current_user.id}:{get_client_ip(request)}")
    raw_bytes = await file.read()
    mime_type = file.content_type or "application/octet-stream"
    sha256_hash = validate_file_bytes(raw_bytes, mime_type)
    extracted_text, extraction_status = extract_text_from_upload(raw_bytes, mime_type)

    content_to_analyze = extracted_text if extracted_text else f"[Uploaded file: {sanitize_filename(file.filename or 'document')}]"
    result = await _execute_and_persist_scan(
        db=db,
        user=current_user,
        content=content_to_analyze,
        requested_type=scan_type,
        ip_address=get_client_ip(request),
        artifact_meta={
            "filename": sanitize_filename(file.filename or "document"),
            "mime_type": mime_type,
            "size_bytes": len(raw_bytes),
            "sha256_hash": sha256_hash,
            "extraction_status": extraction_status,
        },
    )
    return result


@router.get("/history")
def get_scan_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=50),
    scan_type: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = db.query(Scan).filter(Scan.user_id == current_user.id)
    if scan_type and scan_type != "all":
        q = q.filter(Scan.detected_type == scan_type)
    total = q.count()
    scans = (
        q.order_by(Scan.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    items = []
    for s in scans:
        items.append({
            "scan_id": s.id,
            "scan_type": s.scan_type,
            "detected_type": s.detected_type,
            "created_at": s.created_at,
            "preview": s.scan_input.content_preview if s.scan_input else "",
            "risk_score": s.result.risk_score if s.result else 0,
            "risk_category": s.result.risk_category if s.result else "Inconclusive",
            "confidence": s.result.confidence if s.result else 0.0,
        })
    return {"total": total, "page": page, "page_size": page_size, "items": items}


@router.get("/{scan_id}", response_model=ScanResultSchema)
def get_scan_detail(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan or not scan.result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    res = scan.result
    return ScanResultSchema(
        schema_version=res.schema_version,
        scan_id=scan.id,
        scan_type=scan.scan_type,
        detected_type=scan.detected_type,
        timestamp=res.created_at,
        risk_score=res.risk_score,
        risk_category=res.risk_category,
        confidence=res.confidence,
        evidence_reliability=res.evidence_reliability,
        verification_status=res.verification_status,
        executive_summary=res.executive_summary,
        detected_indicators=[
            {
                "indicator_id": ind.indicator_code,
                "name": ind.name,
                "severity": ind.severity,
                "detection_method": ind.detection_method,
                "source": ind.source,
                "reliability": ind.reliability,
                "explanation": ind.explanation,
                "score_contribution": ind.score_contribution,
                "evidence": [
                    {"evidence_type": ev.evidence_type, "snippet": ev.snippet, "location": ev.location}
                    for ev in ind.evidence_items
                ],
            }
            for ind in res.indicators
        ],
        unverified_claims=res.unverified_claims,
        recommended_actions=res.recommended_actions,
        intelligence_sources=[
            {
                "provider": chk.provider,
                "checked_at": chk.checked_at,
                "check_status": chk.check_status,
                "match_status": chk.match_status,
                "relevant_evidence": chk.relevant_evidence,
                "provider_reference": chk.provider_reference,
                "failure_reason": chk.failure_reason,
            }
            for chk in res.intel_checks
        ],
        explanation=res.explanation_json,
    )


async def _execute_and_persist_scan(
    db: Session,
    user: User,
    content: str,
    requested_type: str,
    ip_address: str,
    artifact_meta: dict | None = None,
) -> ScanResultSchema:
    scan = Scan(
        user_id=user.id,
        scan_type=requested_type,
        detected_type=requested_type,
        status="completed",
        retention_expires_at=datetime.now(timezone.utc) + timedelta(days=settings.DATA_RETENTION_DAYS),
    )
    db.add(scan)
    db.flush()

    result = await run_scam_analysis(scan_id=scan.id, content=content, requested_type=requested_type)
    scan.detected_type = result.detected_type

    scan_input = ScanInput(
        scan_id=scan.id,
        content_preview=redact_sensitive_text(content, max_len=240),
        content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        char_length=len(content),
        input_metadata={"has_artifact": artifact_meta is not None},
    )
    db.add(scan_input)

    if artifact_meta:
        db.add(UploadedArtifact(
            scan_id=scan.id,
            original_filename=artifact_meta["filename"],
            mime_type=artifact_meta["mime_type"],
            size_bytes=artifact_meta["size_bytes"],
            sha256_hash=artifact_meta["sha256_hash"],
            extraction_status=artifact_meta["extraction_status"],
        ))

    scan_result = ScanResult(
        scan_id=scan.id,
        schema_version=result.schema_version,
        risk_score=result.risk_score,
        risk_category=result.risk_category,
        confidence=result.confidence,
        evidence_reliability=result.evidence_reliability,
        verification_status=result.verification_status,
        executive_summary=result.executive_summary,
        explanation_json=result.explanation.model_dump(),
        unverified_claims=result.unverified_claims,
        recommended_actions=result.recommended_actions,
    )
    db.add(scan_result)
    db.flush()

    for ind in result.detected_indicators:
        db_ind = RiskIndicator(
            result_id=scan_result.id,
            indicator_code=ind.indicator_id,
            name=ind.name,
            severity=ind.severity,
            detection_method=ind.detection_method,
            source=ind.source,
            reliability=ind.reliability,
            explanation=ind.explanation,
            score_contribution=ind.score_contribution,
        )
        db.add(db_ind)
        db.flush()
        for ev in ind.evidence:
            db.add(EvidenceItem(
                indicator_id=db_ind.id,
                evidence_type=ev.evidence_type,
                snippet=ev.snippet,
                location=ev.location,
            ))

    for chk in result.intelligence_sources:
        db.add(ThreatIntelligenceCheck(
            result_id=scan_result.id,
            provider=chk.provider,
            checked_at=chk.checked_at,
            check_status=chk.check_status,
            match_status=chk.match_status,
            relevant_evidence=chk.relevant_evidence,
            provider_reference=chk.provider_reference,
            failure_reason=chk.failure_reason,
        ))

    db.add(AuditEvent(
        user_id=user.id,
        event_type="scan_completed",
        ip_address=ip_address,
        details={"scan_id": scan.id, "detected_type": result.detected_type, "risk_score": result.risk_score},
    ))
    db.commit()
    return result
