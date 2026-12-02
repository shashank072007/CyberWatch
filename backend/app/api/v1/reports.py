from app.models.scan_assessment import ScanAssessment, latest_report_risk
import json
import logging
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from app.api.deps import get_db, get_current_user, get_optional_user, rate_limiter
from app.models.user import User
from app.models.report import (
    ThreatReport, IndicatorType, ThreatCategory,
    ModerationStatus, PublicationStatus, CommunityClassification
)
from app.models.analysis import URLAnalysisResult
from app.models.report_flag import ReportFlag
from app.schemas.report import ReportCreate, ReportFlagRequest, ReportUpdate
from app.services.security import normalize_and_validate_indicator
from app.services.threat_intel.aggregator import aggregator

router = APIRouter(prefix="/reports", tags=["Community Reports"])
logger = logging.getLogger(__name__)

@router.patch("/{report_id}")
def update_own_report(
    report_id: int,
    update: ReportUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Threat report not found.")
    if report.submitted_by_id != current_user.id:
        raise HTTPException(status_code=403, detail="Only the report submitter can edit this report.")
    if report.moderation_status != ModerationStatus.PENDING:
        raise HTTPException(status_code=409, detail="Only reports awaiting moderation can be edited.")

    changes = update.model_dump(exclude_unset=True)
    if "indicator" in changes and changes["indicator"] is not None:
        if report.analyses:
            raise HTTPException(status_code=409, detail="The indicator cannot be changed after provider analysis exists.")
        normalized, _, indicator_type = normalize_and_validate_indicator(changes["indicator"])
        duplicate = db.query(ThreatReport).filter(
            ThreatReport.indicator == normalized,
            ThreatReport.id != report.id,
            ThreatReport.moderation_status.in_([ModerationStatus.PENDING, ModerationStatus.UNDER_REVIEW, ModerationStatus.APPROVED]),
        ).first()
        if duplicate:
            raise HTTPException(status_code=409, detail="This indicator has already been reported.")
        report.indicator = normalized
        report.indicator_type = IndicatorType[indicator_type]
    if changes.get("title") is not None:
        report.title = changes["title"].strip()
    if changes.get("description") is not None:
        report.description = changes["description"].strip()
    if changes.get("threat_category") is not None:
        report.threat_category = changes["threat_category"]
    db.commit()
    db.refresh(report)
    return {"id": report.id, "indicator": report.indicator, "title": report.title,
            "description": report.description, "threat_category": report.threat_category.value,
            "moderation_status": report.moderation_status.value}

@router.delete("/{report_id}", status_code=status.HTTP_200_OK)
def delete_own_pending_report(
    report_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Threat report not found.")
    if report.submitted_by_id != current_user.id:
        raise HTTPException(status_code=403, detail="Only the report submitter can delete this report.")
    if report.moderation_status != ModerationStatus.PENDING:
        raise HTTPException(status_code=409, detail="Only reports awaiting moderation can be deleted.")
    db.delete(report)
    db.commit()
    return {"message": "Pending report deleted."}

@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limiter(requests_per_minute=10))]
)
async def create_report(
    report_in: ReportCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Normalize and validate indicator (prevents SSRF and invalid schemes)
    normalized_url, hostname, detected_type = normalize_and_validate_indicator(report_in.indicator)

    # Check for duplicate pending or published report
    existing = db.query(ThreatReport).filter(
        ThreatReport.indicator == normalized_url,
        ThreatReport.moderation_status.in_([ModerationStatus.PENDING, ModerationStatus.UNDER_REVIEW, ModerationStatus.APPROVED])
    ).first()

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"This indicator has already been reported (Report ID: {existing.id}, Status: {existing.moderation_status.value})."
        )

    assessment = None
    if report_in.scan_assessment_id is not None:
        assessment = db.query(ScanAssessment).filter_by(
            id=report_in.scan_assessment_id, user_id=current_user.id,
            normalized_indicator=normalized_url,
        ).with_for_update().first()
        if not assessment:
            raise HTTPException(status_code=404, detail="Matching owned scan assessment not found.")
        if not assessment.provider_results or any(row.report_id for row in assessment.provider_results):
            raise HTTPException(status_code=409, detail="Assessment has no attachable evidence.")

    # Indicator type
    final_type = IndicatorType[detected_type]

    # Create new report record in PENDING state
    report = ThreatReport(
        indicator=normalized_url,
        indicator_type=final_type,
        title=report_in.title.strip(),
        description=report_in.description.strip(),
        threat_category=report_in.threat_category,
        submitted_by_id=current_user.id,
        submission_timestamp=datetime.now(timezone.utc),
        moderation_status=ModerationStatus.PENDING,
        publication_status=PublicationStatus.DRAFT,
        flag_count=0
    )
    db.add(report)
    if assessment:
        db.flush()
        for row in assessment.provider_results:
            row.report_id = report.id
    db.commit()
    db.refresh(report)

    # Run threat intelligence scan if requested
    analysis_res = None
    if not assessment and report_in.run_live_analysis and report_in.consent_external_sharing:
        try:
            analysis_res = await aggregator.analyze_indicator(
                db=db,
                raw_indicator=normalized_url,
                user_id=current_user.id,
                report_id=report.id
            )
        except Exception:
            logger.exception("Report %s was saved, but its requested provider analysis failed.", report.id)

    return {
        "id": report.id,
        "indicator": report.indicator,
        "indicator_type": report.indicator_type.value,
        "title": report.title,
        "description": report.description,
        "threat_category": report.threat_category.value,
        "moderation_status": report.moderation_status.value,
        "publication_status": report.publication_status.value,
        "submission_timestamp": report.submission_timestamp,
        "message": "Report submitted successfully! It is currently pending moderation by our security team.",
        "analysis": analysis_res,
        "analysis_skipped": bool(report_in.run_live_analysis and (not report_in.consent_external_sharing or analysis_res is None)),
        "analysis_message": ("Analysis was skipped because external sharing was not authorized."
                             if report_in.run_live_analysis and not report_in.consent_external_sharing
                             else "Analysis could not be completed; retry it from the scanner."
                             if report_in.run_live_analysis and analysis_res is None else None)
    }

@router.get("")
def list_community_reports(
    query: Optional[str] = Query(None, description="Search indicator or keyword"),
    threat_category: Optional[ThreatCategory] = None,
    classification: Optional[CommunityClassification] = None,
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db)
):
    """
    Public community feed: Returns APPROVED & PUBLISHED threat reports.
    """
    q = db.query(ThreatReport).filter(
        ThreatReport.publication_status == PublicationStatus.PUBLISHED,
        ThreatReport.moderation_status == ModerationStatus.APPROVED
    )

    if query:
        search_filter = f"%{query.strip()}%"
        q = q.filter(
            or_(
                ThreatReport.indicator.ilike(search_filter),
                ThreatReport.title.ilike(search_filter),
                ThreatReport.description.ilike(search_filter)
            )
        )

    if threat_category:
        q = q.filter(ThreatReport.threat_category == threat_category)

    if classification:
        q = q.filter(ThreatReport.community_classification == classification)

    total_count = q.count()
    offset = (page - 1) * limit
    reports = q.order_by(ThreatReport.submission_timestamp.desc()).offset(offset).limit(limit).all()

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
            "submitted_by_name": r.submitter.full_name if r.submitter else "Community Member",
            "submission_timestamp": r.submission_timestamp,
            "moderation_status": r.moderation_status.value,
            "publication_status": r.publication_status.value,
            "community_classification": r.community_classification.value if r.community_classification else None,
            "review_timestamp": r.review_timestamp,
            "flag_count": r.flag_count,
            "risk_assessment": latest_report_risk(r),
            "analyses": analyses_summary
        })

    return {
        "items": items,
        "total": total_count,
        "page": page,
        "limit": limit,
        "total_pages": (total_count + limit - 1) // limit if total_count > 0 else 1
    }

@router.get("/{report_id}")
def get_report_details(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_user)
):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat report not found."
        )

    # Access control: Unapproved/unpublished reports are visible only to the submitter or an administrator
    is_owner = current_user and current_user.id == report.submitted_by_id
    is_admin = current_user and current_user.role.value == "ADMIN"
    is_published = (report.publication_status == PublicationStatus.PUBLISHED and report.moderation_status == ModerationStatus.APPROVED)

    if not (is_published or is_owner or is_admin):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This report is pending moderation and is not yet publicly visible."
        )

    # Collect detailed analyses
    analyses_details = []
    for a in report.analyses:
        details_obj = {}
        if a.threat_details:
            try:
                details_obj = json.loads(a.threat_details)
            except Exception:
                details_obj = {"raw": a.threat_details}

        analyses_details.append({
            "id": a.id,
            "provider": a.provider,
            "overall_classification": a.overall_classification.value,
            "threat_score": a.threat_score,
            "malicious_count": a.malicious_count,
            "suspicious_count": a.suspicious_count,
            "harmless_count": a.harmless_count,
            "undetected_count": a.undetected_count,
            "threat_details": details_obj,
            "is_mock_provider": a.is_mock_provider,
            "provider_status": a.provider_status.value,
            "scan_assessment_id": a.scan_assessment_id,
            "created_at": a.created_at
        })

    return {
        "id": report.id,
        "indicator": report.indicator,
        "indicator_type": report.indicator_type.value,
        "title": report.title,
        "description": report.description,
        "threat_category": report.threat_category.value,
        "submitted_by_id": report.submitted_by_id,
        "submitted_by_name": report.submitter.full_name if report.submitter else "Anonymous",
        "submission_timestamp": report.submission_timestamp,
        "moderation_status": report.moderation_status.value,
        "publication_status": report.publication_status.value,
        "community_classification": report.community_classification.value if report.community_classification else None,
        "admin_notes": report.admin_notes if (is_owner or is_admin) else None,
        "reviewed_by_id": report.reviewed_by_id,
        "reviewer_name": report.reviewer.full_name if report.reviewer else None,
        "review_timestamp": report.review_timestamp,
        "flag_count": report.flag_count,
        "risk_assessment": latest_report_risk(report),
        "analyses": analyses_details
    }

@router.post(
    "/{report_id}/flag",
    dependencies=[Depends(rate_limiter(requests_per_minute=5))]
)
def flag_report(
    report_id: int,
    flag_in: ReportFlagRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Users can report potentially incorrect, abusive, or spam reports for administrative review.
    """
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat report not found."
        )

    if db.query(ReportFlag).filter_by(report_id=report.id, user_id=current_user.id).first():
        raise HTTPException(status_code=409, detail="You have already flagged this report.")
    flag = ReportFlag(report_id=report.id, user_id=current_user.id,
                      reason=flag_in.reason.strip() if flag_in.reason and flag_in.reason.strip() else None)
    db.add(flag)
    report.flag_count += 1
    # If heavily flagged, automatically flag for administrative re-review
    if report.flag_count >= 5 and report.moderation_status == ModerationStatus.APPROVED:
        report.moderation_status = ModerationStatus.UNDER_REVIEW

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="You have already flagged this report.")
    return {"message": "Thank you for helping keep the community safe. The report has been flagged for administrator review.", "flag_count": report.flag_count}
