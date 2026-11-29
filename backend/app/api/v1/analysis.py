import json
from fastapi import APIRouter, Depends, HTTPException, status, Response
from sqlalchemy.orm import Session
from typing import List, Optional

from app.api.deps import get_db, get_optional_user, get_current_user, rate_limiter
from app.models.user import User
from app.models.analysis import URLAnalysisResult
from app.models.report import ThreatReport, ModerationStatus, PublicationStatus
from app.schemas.analysis import URLAnalysisRequest, URLAnalysisResponse, DomainIntelligenceRequest
from app.services.threat_intel.aggregator import aggregator
from app.models.scan_assessment import ScanAssessment
from app.services.domain_reputation import collect_domain_intelligence
from app.services.security import normalize_and_validate_indicator
from app.services.security_report import build_report_data, render_pdf

router = APIRouter(prefix="/analysis", tags=["Threat Analysis"])

@router.post(
    "/url",
    response_model=URLAnalysisResponse,
    dependencies=[Depends(rate_limiter(requests_per_minute=20))]
)
async def analyze_url(
    req: URLAnalysisRequest,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_user)
):
    """
    Submits a URL or domain to external threat intelligence providers (VirusTotal, URLhaus)
    without opening or dereferencing the URL on the server.
    """
    if not req.consent_external_sharing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Consent to inspect the indicator with external threat intelligence providers is required."
        )

    user_id = current_user.id if current_user else None
    result = await aggregator.analyze_indicator(
        db=db,
        raw_indicator=req.indicator,
        user_id=user_id
    )
    return result

@router.get("/recent")
def get_recent_analyses(db: Session = Depends(get_db)):
    """
    Returns recent threat intelligence scans for community awareness.
    """
    recent = db.query(URLAnalysisResult).outerjoin(ThreatReport, URLAnalysisResult.report_id == ThreatReport.id).filter(
        (ThreatReport.moderation_status == ModerationStatus.APPROVED) &
        (ThreatReport.publication_status == PublicationStatus.PUBLISHED)
    ).order_by(
        URLAnalysisResult.created_at.desc()
    ).limit(10).all()

    return [
        {
            "id": a.id,
            "indicator": a.indicator,
            "provider": a.provider,
            "overall_classification": a.overall_classification.value,
            "threat_score": a.threat_score,
            "malicious_count": a.malicious_count,
            "suspicious_count": a.suspicious_count,
            "harmless_count": a.harmless_count,
            "is_mock_provider": a.is_mock_provider,
            "created_at": a.created_at
        }
        for a in recent
    ]

@router.get("/{analysis_id}")
def get_analysis_by_id(
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_user),
):
    record = db.query(URLAnalysisResult).outerjoin(ThreatReport, URLAnalysisResult.report_id == ThreatReport.id).filter(
        URLAnalysisResult.id == analysis_id,
        (ThreatReport.id.is_(None)) | (
            (ThreatReport.moderation_status == ModerationStatus.APPROVED) &
            (ThreatReport.publication_status == PublicationStatus.PUBLISHED)
        )
    ).first()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis record not found."
        )

    report_is_public = bool(
        record.report and record.report.moderation_status == ModerationStatus.APPROVED
        and record.report.publication_status == PublicationStatus.PUBLISHED
    )
    is_owner = current_user and record.user_id == current_user.id
    is_admin = current_user and current_user.role.value == "ADMIN"
    if not (report_is_public or is_owner or is_admin):
        raise HTTPException(status_code=404, detail="Analysis record not found.")

    details = {}
    if record.threat_details:
        try:
            details = json.loads(record.threat_details)
        except Exception:
            details = {"raw": record.threat_details}

    return {
        "id": record.id,
        "indicator": record.indicator,
        "provider": record.provider,
        "overall_classification": record.overall_classification.value,
        "threat_score": record.threat_score,
        "malicious_count": record.malicious_count,
        "suspicious_count": record.suspicious_count,
        "harmless_count": record.harmless_count,
        "undetected_count": record.undetected_count,
        "threat_details": details,
        "is_mock_provider": record.is_mock_provider,
        "provider_status": record.provider_status.value,
        "created_at": record.created_at,
        "scan_assessment_id": record.scan_assessment_id,
        "risk_assessment": json.loads(record.assessment.risk_evidence) if record.assessment else None,
        "url_features": json.loads(record.assessment.url_features) if record.assessment else None,
        "ml_prediction": json.loads(record.assessment.ml_prediction) if record.assessment else None,
        "brand_findings": json.loads(record.assessment.brand_findings or "[]") if record.assessment else [],
    }


@router.post("/{assessment_id}/domain-intelligence", dependencies=[Depends(rate_limiter(requests_per_minute=5))])
async def analyze_domain_reputation(
    assessment_id: int,
    request: DomainIntelligenceRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not request.consent_external_sharing:
        raise HTTPException(status_code=400, detail="Consent to passive DNS, RDAP, and TLS metadata lookups is required.")
    assessment = db.query(ScanAssessment).filter(ScanAssessment.id == assessment_id).first()
    if not assessment or (assessment.user_id != current_user.id and current_user.role.value != "ADMIN"):
        raise HTTPException(status_code=404, detail="Scan assessment not found.")
    _, hostname, indicator_type = normalize_and_validate_indicator(assessment.normalized_indicator)
    if indicator_type == "IP":
        raise HTTPException(status_code=400, detail="Domain registration and DNS reputation checks require a domain name.")
    observation = await collect_domain_intelligence(hostname)
    assessment.domain_intelligence = json.dumps(observation)
    db.commit()
    return observation


@router.get("/{assessment_id}/report.pdf")
def download_assessment_report(
    assessment_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    assessment = db.query(ScanAssessment).filter(ScanAssessment.id == assessment_id).first()
    if not assessment:
        raise HTTPException(status_code=404, detail="Security report not found.")
    providers = db.query(URLAnalysisResult).filter(
        URLAnalysisResult.scan_assessment_id == assessment.id
    ).order_by(URLAnalysisResult.id.asc()).all()
    report_is_public = any(
        item.report and item.report.moderation_status == ModerationStatus.APPROVED
        and item.report.publication_status == PublicationStatus.PUBLISHED for item in providers
    )
    if assessment.user_id != current_user.id and current_user.role.value != "ADMIN" and not report_is_public:
        raise HTTPException(status_code=404, detail="Security report not found.")
    def parse_json(value, fallback):
        try:
            return json.loads(value) if value else fallback
        except (ValueError, TypeError):
            return fallback
    assessment_data = {
        "id": assessment.id, "normalized_indicator": assessment.normalized_indicator,
        "created_at": assessment.created_at.isoformat(),
        "risk_assessment": parse_json(assessment.risk_evidence, {}),
        "url_features": parse_json(assessment.url_features, {}),
        "ml_prediction": parse_json(assessment.ml_prediction, {}),
        "domain_intelligence": parse_json(assessment.domain_intelligence, None),
        "brand_findings": parse_json(assessment.brand_findings, []),
    }
    provider_data = [{
        "provider": item.provider, "provider_status": item.provider_status.value,
        "overall_classification": item.overall_classification.value,
        "malicious_count": item.malicious_count, "suspicious_count": item.suspicious_count,
        "threat_score": item.threat_score, "threat_details": parse_json(item.threat_details, {}),
        "is_mock_provider": item.is_mock_provider, "created_at": item.created_at.isoformat(),
    } for item in providers]
    report = build_report_data(assessment_data, provider_data)
    return Response(
        content=render_pdf(report), media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="cyberwatch-assessment-{assessment.id}.pdf"',
                 "Cache-Control": "private, no-store"},
    )
