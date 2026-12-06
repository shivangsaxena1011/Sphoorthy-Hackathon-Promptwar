from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.models import Scan, ScanResult, User
from app.core.security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/metrics")
def get_dashboard_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total_scans = db.query(Scan).filter(Scan.user_id == current_user.id).count()

    high_risk_count = (
        db.query(Scan)
        .join(ScanResult, Scan.id == ScanResult.scan_id)
        .filter(Scan.user_id == current_user.id, ScanResult.risk_score >= 60)
        .count()
    )

    category_rows = (
        db.query(Scan.detected_type, func.count(Scan.id))
        .filter(Scan.user_id == current_user.id)
        .group_by(Scan.detected_type)
        .all()
    )
    categories = [{"category": row[0], "count": row[1]} for row in category_rows]

    risk_rows = (
        db.query(ScanResult.risk_category, func.count(ScanResult.id))
        .join(Scan, Scan.id == ScanResult.scan_id)
        .filter(Scan.user_id == current_user.id)
        .group_by(ScanResult.risk_category)
        .all()
    )
    risk_distribution = [{"risk_category": row[0], "count": row[1]} for row in risk_rows]

    recent_scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(Scan.created_at.desc())
        .limit(5)
        .all()
    )
    recent = [
        {
            "scan_id": s.id,
            "detected_type": s.detected_type,
            "risk_score": s.result.risk_score if s.result else 0,
            "risk_category": s.result.risk_category if s.result else "Inconclusive",
            "created_at": s.created_at,
        }
        for s in recent_scans
    ]

    return {
        "total_scans": total_scans,
        "high_risk_detections": high_risk_count,
        "categories": categories,
        "risk_distribution": risk_distribution,
        "recent_scans": recent,
    }
