from app.models.scan_assessment import latest_report_risk
import json
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.api.deps import get_db, get_current_admin
from app.models.user import User, UserRole
from app.models.report import (
    ThreatReport, ModerationStatus, PublicationStatus,
    CommunityClassification, ThreatCategory
)
from app.models.analysis import URLAnalysisResult
from app.models.audit import AdminAuditLog
from app.models.source import ThreatIntelSource
from app.schemas.admin import AdminDashboardStats, AuditLogOut, UserAdminView, UserStatusUpdate
from app.schemas.report import ReportModerationUpdate
from app.services.audit import log_admin_action
from app.config import settings
from app.models.verified_brand import VerifiedBrand
from app.schemas.admin import VerifiedBrandCreate, VerifiedBrandUpdate
from app.services.security import normalize_and_validate_indicator
from sqlalchemy.exc import IntegrityError

router = APIRouter(prefix="/admin", tags=["Administrator Operations"])


def _brand_domain(raw: str) -> str:
    if "://" in raw or "/" in raw or "@" in raw:
        raise HTTPException(status_code=400, detail="Enter a domain name without a URL path or credentials.")
    _, hostname, kind = normalize_and_validate_indicator(raw)
    if kind != "DOMAIN":
        raise HTTPException(status_code=400, detail="A verified brand requires a public domain name.")
    return hostname


def _brand_dict(brand: VerifiedBrand) -> dict:
    return {
        "id": brand.id, "brand_name": brand.brand_name, "official_domain": brand.official_domain,
        "legitimate_domains": json.loads(brand.legitimate_domains or "[]"), "category": brand.category,
        "verification_source": brand.verification_source, "verified_at": brand.verified_at,
        "is_active": brand.is_active,
    }


@router.get("/brands")
def list_verified_brands(
    active_only: bool = True, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    admin: User = Depends(get_current_admin), db: Session = Depends(get_db),
):
    query = db.query(VerifiedBrand)
    if active_only:
        query = query.filter(VerifiedBrand.is_active.is_(True))
    rows = query.order_by(VerifiedBrand.brand_name.asc()).offset(offset).limit(limit).all()
    return {"items": [_brand_dict(item) for item in rows], "limit": limit, "offset": offset}


@router.post("/brands", status_code=status.HTTP_201_CREATED)
def create_verified_brand(
    payload: VerifiedBrandCreate, request: Request,
    admin: User = Depends(get_current_admin), db: Session = Depends(get_db),
):
    domain = _brand_domain(payload.official_domain)
    variants = sorted({_brand_domain(value) for value in payload.legitimate_domains})
    row = VerifiedBrand(
        brand_name=payload.brand_name.strip(), official_domain=domain,
        legitimate_domains=json.dumps(variants), category=payload.category,
        verification_source=payload.verification_source.strip(), created_by=admin.id,
    )
    db.add(row)
    try:
        db.flush()
        log_admin_action(db, admin.id, "VERIFIED_BRAND_CREATED", "VERIFIED_BRAND", row.id,
                         {"official_domain": domain}, request.client.host if request.client else None)
        db.commit()
        db.refresh(row)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="A brand record for this official domain already exists.")
    return _brand_dict(row)


@router.patch("/brands/{brand_id}")
def update_verified_brand(
    brand_id: int, payload: VerifiedBrandUpdate, request: Request,
    admin: User = Depends(get_current_admin), db: Session = Depends(get_db),
):
    row = db.query(VerifiedBrand).filter(VerifiedBrand.id == brand_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Verified brand record not found.")
    values = payload.model_dump(exclude_unset=True)
    if "official_domain" in values and values["official_domain"] is not None:
        values["official_domain"] = _brand_domain(values["official_domain"])
    if values.get("legitimate_domains") is not None:
        values["legitimate_domains"] = json.dumps(sorted({_brand_domain(item) for item in values["legitimate_domains"]}))
    for key, value in values.items():
        if key == "brand_name" and value is not None:
            value = value.strip()
        if key == "verification_source" and value is not None:
            value = value.strip()
        setattr(row, key, value)
    try:
        log_admin_action(db, admin.id, "VERIFIED_BRAND_UPDATED", "VERIFIED_BRAND", row.id,
                         {"fields": sorted(values)}, request.client.host if request.client else None)
        db.commit()
        db.refresh(row)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="A brand record for this official domain already exists.")
    return _brand_dict(row)


@router.delete("/brands/{brand_id}")
def deactivate_verified_brand(
    brand_id: int, request: Request,
    admin: User = Depends(get_current_admin), db: Session = Depends(get_db),
):
    row = db.query(VerifiedBrand).filter(VerifiedBrand.id == brand_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Verified brand record not found.")
    row.is_active = False
    log_admin_action(db, admin.id, "VERIFIED_BRAND_DEACTIVATED", "VERIFIED_BRAND", row.id,
                     {"official_domain": row.official_domain}, request.client.host if request.client else None)
    db.commit()
    return {"id": row.id, "is_active": False}

@router.get("/dashboard", response_model=AdminDashboardStats)
def get_admin_dashboard(
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    total_users = db.query(User).count()
    total_reports = db.query(ThreatReport).count()
    pending = db.query(ThreatReport).filter(ThreatReport.moderation_status == ModerationStatus.PENDING).count()
    under_review = db.query(ThreatReport).filter(ThreatReport.moderation_status == ModerationStatus.UNDER_REVIEW).count()
    approved = db.query(ThreatReport).filter(ThreatReport.moderation_status == ModerationStatus.APPROVED).count()
    rejected = db.query(ThreatReport).filter(ThreatReport.moderation_status == ModerationStatus.REJECTED).count()
    total_analyses = db.query(URLAnalysisResult).count()
    flagged = db.query(ThreatReport).filter(ThreatReport.flag_count > 0).count()

    # Classification breakdown
    classification_counts = {}
    for c in CommunityClassification:
        cnt = db.query(ThreatReport).filter(ThreatReport.community_classification == c).count()
        classification_counts[c.value] = cnt

    # Threat category breakdown
    category_counts = {}
    for cat in ThreatCategory:
        cnt = db.query(ThreatReport).filter(ThreatReport.threat_category == cat).count()
        category_counts[cat.value] = cnt

    return AdminDashboardStats(
        total_users=total_users,
        total_reports=total_reports,
        pending_reports=pending,
        under_review_reports=under_review,
        approved_reports=approved,
        rejected_reports=rejected,
        total_analyses=total_analyses,
        flagged_reports=flagged,
        classification_breakdown=classification_counts,
        category_breakdown=category_counts
    )

@router.get("/reports")
def list_admin_reports(
    status_filter: Optional[ModerationStatus] = None,
    page: int = Query(1, ge=1),
    limit: int = Query(25, ge=1, le=100),
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    q = db.query(ThreatReport)
    if status_filter:
        q = q.filter(ThreatReport.moderation_status == status_filter)

    total_count = q.count()
    offset = (page - 1) * limit
    reports = q.order_by(ThreatReport.submission_timestamp.desc()).offset(offset).limit(limit).all()

    items = []
    for r in reports:
        analyses_summary = [
            {
                "id": a.id,
                "provider": a.provider,
                "overall_classification": a.overall_classification.value,
                "threat_score": a.threat_score,
                "malicious_count": a.malicious_count,
                "suspicious_count": a.suspicious_count,
                "is_mock": a.is_mock_provider,
                "status": a.provider_status.value
            }
            for a in r.analyses
        ]

        items.append({
            "id": r.id,
            "indicator": r.indicator,
            "indicator_type": r.indicator_type.value,
            "title": r.title,
            "description": r.description,
            "threat_category": r.threat_category.value,
            "submitted_by_id": r.submitted_by_id,
            "submitted_by_name": r.submitter.full_name if r.submitter else "Unknown",
            "submission_timestamp": r.submission_timestamp,
            "moderation_status": r.moderation_status.value,
            "publication_status": r.publication_status.value,
            "community_classification": r.community_classification.value if r.community_classification else None,
            "admin_notes": r.admin_notes,
            "reviewed_by_id": r.reviewed_by_id,
            "reviewer_name": r.reviewer.full_name if r.reviewer else None,
            "review_timestamp": r.review_timestamp,
            "flag_count": r.flag_count,
            "flags": [{"reason": f.reason, "created_at": f.created_at,
                       "reporter": f.user.full_name if f.user else "Community member"} for f in r.flags],
            "risk_assessment": latest_report_risk(r),
            "analyses": analyses_summary
        })

    return {
        "items": items,
        "total": total_count,
        "page": page,
        "limit": limit
    }

@router.get("/reports/pending")
def get_pending_moderation_queue(
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    reports = db.query(ThreatReport).filter(
        ThreatReport.moderation_status.in_([ModerationStatus.PENDING, ModerationStatus.UNDER_REVIEW])
    ).order_by(ThreatReport.submission_timestamp.asc()).all()

    items = []
    for r in reports:
        analyses_summary = [
            {
                "provider": a.provider,
                "overall_classification": a.overall_classification.value,
                "threat_score": a.threat_score,
                "malicious_count": a.malicious_count,
                "suspicious_count": a.suspicious_count,
                "is_mock": a.is_mock_provider
            }
            for a in r.analyses
        ]
        items.append({
            "id": r.id,
            "indicator": r.indicator,
            "indicator_type": r.indicator_type.value,
            "title": r.title,
            "description": r.description,
            "threat_category": r.threat_category.value,
            "submitted_by_name": r.submitter.full_name if r.submitter else "Unknown",
            "submission_timestamp": r.submission_timestamp,
            "moderation_status": r.moderation_status.value,
            "publication_status": r.publication_status.value,
            "flag_count": r.flag_count,
            "flags": [{"reason": f.reason, "created_at": f.created_at,
                       "reporter": f.user.full_name if f.user else "Community member"} for f in r.flags],
            "risk_assessment": latest_report_risk(r),
            "analyses": analyses_summary
        })

    return items

@router.patch("/reports/{report_id}/status")
def moderate_report(
    report_id: int,
    action_in: ReportModerationUpdate,
    request: Request,
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat report not found."
        )

    old_status = report.moderation_status.value
    new_status = action_in.moderation_status

    # Validate classification requirement for approved reports
    if new_status == ModerationStatus.APPROVED and not action_in.community_classification:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Approved community reports must receive a classification (CONFIRMED_MALICIOUS, BENIGN, or INCONCLUSIVE)."
        )

    # Update moderation fields
    report.moderation_status = new_status
    report.reviewed_by_id = admin.id
    report.review_timestamp = datetime.now(timezone.utc)
    if action_in.admin_notes is not None:
        report.admin_notes = action_in.admin_notes

    if new_status == ModerationStatus.APPROVED:
        report.community_classification = action_in.community_classification
        report.publication_status = PublicationStatus.PUBLISHED
    elif new_status == ModerationStatus.REJECTED:
        report.publication_status = PublicationStatus.ARCHIVED
    elif new_status == ModerationStatus.UNDER_REVIEW:
        report.publication_status = PublicationStatus.DRAFT

    # Create immutable audit log entry
    client_ip = request.client.host if request.client else None
    log_admin_action(
        db=db,
        admin_id=admin.id,
        action=f"MODERATE_REPORT_{new_status.value}",
        target_type="REPORT",
        target_id=report.id,
        details={
            "old_status": old_status,
            "new_status": new_status.value,
            "community_classification": action_in.community_classification.value if action_in.community_classification else None,
            "admin_notes": action_in.admin_notes,
            "indicator": report.indicator
        },
        ip_address=client_ip
    )
    db.commit()

    return {
        "message": f"Report #{report.id} moderation updated to {new_status.value}.",
        "id": report.id,
        "moderation_status": report.moderation_status.value,
        "publication_status": report.publication_status.value,
        "community_classification": report.community_classification.value if report.community_classification else None,
        "reviewed_by": admin.full_name,
        "review_timestamp": report.review_timestamp
    }

@router.delete("/reports/{report_id}")
def delete_report(
    report_id: int,
    request: Request,
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat report not found."
        )

    indicator = report.indicator
    client_ip = request.client.host if request.client else None

    # Log deletion in audit logs before removing
    log_admin_action(
        db=db,
        admin_id=admin.id,
        action="DELETE_REPORT",
        target_type="REPORT",
        target_id=report.id,
        details={"indicator": indicator, "reason": "Administrative deletion of abusive/spam content"},
        ip_address=client_ip
    )
    db.commit()

    db.delete(report)
    db.commit()
    return {"message": f"Report #{report_id} ({indicator}) deleted successfully."}

@router.get("/users", response_model=List[UserAdminView])
def list_admin_users(
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    users = db.query(User).order_by(User.created_at.desc()).all()
    out = []
    for u in users:
        report_cnt = db.query(ThreatReport).filter(ThreatReport.submitted_by_id == u.id).count()
        out.append(UserAdminView(
            id=u.id,
            email=u.email,
            full_name=u.full_name,
            role=u.role,
            is_active=u.is_active,
            created_at=u.created_at,
            reports_submitted=report_cnt
        ))
    return out

@router.patch("/users/{user_id}/status")
def update_user_status(
    user_id: int,
    status_in: UserStatusUpdate,
    request: Request,
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found."
        )

    # Prevent admin from deactivating themselves
    if target_user.id == admin.id and status_in.is_active is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account."
        )
    if target_user.id == admin.id and status_in.role is not None and status_in.role != UserRole.ADMIN:
        raise HTTPException(status_code=400, detail="Administrators cannot remove their own administrator role.")

    changes = {}
    if status_in.is_active is not None:
        changes["is_active"] = {"old": target_user.is_active, "new": status_in.is_active}
        target_user.is_active = status_in.is_active

    if status_in.role is not None:
        changes["role"] = {"old": target_user.role.value, "new": status_in.role.value}
        target_user.role = status_in.role

    client_ip = request.client.host if request.client else None
    log_admin_action(
        db=db,
        admin_id=admin.id,
        action="UPDATE_USER_STATUS",
        target_type="USER",
        target_id=target_user.id,
        details=changes,
        ip_address=client_ip
    )
    db.commit()

    return {"message": f"User #{user_id} updated successfully.", "user_id": user_id, "changes": changes}

@router.get("/audit-logs")
def get_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    logs = db.query(AdminAuditLog).order_by(AdminAuditLog.created_at.desc()).limit(limit).all()

    return [
        {
            "id": l.id,
            "admin_id": l.admin_id,
            "admin_name": l.admin.full_name if l.admin else "System/Bootstrap",
            "admin_email": l.admin.email if l.admin else "system@cyberwatch.org",
            "action": l.action,
            "target_type": l.target_type,
            "target_id": l.target_id,
            "details": l.details,
            "ip_address": l.ip_address,
            "created_at": l.created_at
        }
        for l in logs
    ]

@router.get("/sources")
def get_threat_intel_sources_status(
    admin: User = Depends(get_current_admin),
    db: Session = Depends(get_db)
):
    """
    Returns integration and connectivity status of external threat intelligence providers.
    """
    vt_key_present = bool(settings.VIRUSTOTAL_API_KEY)
    urlhaus_key_present = bool(settings.URLHAUS_API_KEY)
    
    return [
        {
            "name": "VirusTotal v3",
            "status": "OPERATIONAL" if vt_key_present else "KEY_MISSING",
            "is_enabled": vt_key_present,
            "mode": "Live API" if vt_key_present else "Unavailable (API key required)",
            "description": "Multi-engine malware and malicious URL scanner."
        },
        {
            "name": "URLhaus (abuse.ch)",
            "status": "OPERATIONAL" if urlhaus_key_present else "KEY_MISSING",
            "is_enabled": urlhaus_key_present,
            "mode": "Live API" if urlhaus_key_present else "Unavailable (API key required)",
            "description": "Community malware distribution tracker and blacklists."
        }
    ]
