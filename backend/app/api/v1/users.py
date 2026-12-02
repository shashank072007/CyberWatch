import json
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Dict, Any

from app.api.deps import get_db, get_current_user
from app.models.user import User
from app.models.report import ThreatReport, ModerationStatus
from app.models.analysis import URLAnalysisResult
from app.schemas.user import UserProfile, UserUpdate
from app.schemas.report import ReportOut
from app.services.auth import verify_password, get_password_hash

router = APIRouter(prefix="/users", tags=["Users"])

@router.get("/me", response_model=UserProfile)
def get_user_profile(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    total = db.query(ThreatReport).filter(ThreatReport.submitted_by_id == current_user.id).count()
    approved = db.query(ThreatReport).filter(
        ThreatReport.submitted_by_id == current_user.id,
        ThreatReport.moderation_status == ModerationStatus.APPROVED
    ).count()
    pending = db.query(ThreatReport).filter(
        ThreatReport.submitted_by_id == current_user.id,
        ThreatReport.moderation_status.in_([ModerationStatus.PENDING, ModerationStatus.UNDER_REVIEW])
    ).count()

    return UserProfile(
        id=current_user.id,
        full_name=current_user.full_name,
        email=current_user.email,
        role=current_user.role,
        is_active=current_user.is_active,
        created_at=current_user.created_at,
        total_submissions=total,
        approved_submissions=approved,
        pending_submissions=pending
    )

@router.patch("/me", response_model=UserProfile)
def update_user_profile(
    update_data: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if update_data.full_name:
        current_user.full_name = update_data.full_name.strip()

    if update_data.new_password:
        if not update_data.current_password:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password is required to set a new password."
            )
        if not verify_password(update_data.current_password, current_user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password verification failed."
            )
        if len(update_data.new_password) < 8:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="New password must be at least 8 characters long."
            )
        current_user.hashed_password = get_password_hash(update_data.new_password)

    db.commit()
    db.refresh(current_user)

    return get_user_profile(current_user=current_user, db=db)

@router.get("/me/reports")
def get_user_submission_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    reports = db.query(ThreatReport).filter(
        ThreatReport.submitted_by_id == current_user.id
    ).order_by(ThreatReport.submission_timestamp.desc()).all()

    results = []
    for r in reports:
        analyses_data = [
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

        results.append({
            "id": r.id,
            "indicator": r.indicator,
            "indicator_type": r.indicator_type.value,
            "title": r.title,
            "description": r.description,
            "threat_category": r.threat_category.value,
            "submitted_by_id": r.submitted_by_id,
            "submitted_by_name": current_user.full_name,
            "submission_timestamp": r.submission_timestamp,
            "moderation_status": r.moderation_status.value,
            "publication_status": r.publication_status.value,
            "community_classification": r.community_classification.value if r.community_classification else None,
            "admin_notes": r.admin_notes,
            "review_timestamp": r.review_timestamp,
            "flag_count": r.flag_count,
            "analyses": analyses_data
        })

    return results

@router.get("/me/analyses")
def get_user_analyses_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    analyses = db.query(URLAnalysisResult).filter(
        URLAnalysisResult.user_id == current_user.id
    ).order_by(URLAnalysisResult.created_at.desc()).limit(50).all()

    return [
        {
            "id": a.id,
            "indicator": a.indicator,
            "provider": a.provider,
            "risk_assessment": json.loads(a.assessment.risk_evidence) if a.assessment else None,
            "assessment_id": a.scan_assessment_id,
            "classification": a.overall_classification.value,
            "threat_score": a.threat_score,
            "malicious_count": a.malicious_count,
            "suspicious_count": a.suspicious_count,
            "harmless_count": a.harmless_count,
            "is_mock": a.is_mock_provider,
            "created_at": a.created_at
        }
        for a in analyses
    ]
