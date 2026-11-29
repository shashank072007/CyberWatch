from pydantic import BaseModel, Field
from datetime import datetime, timezone
from typing import List, Optional, Any, Dict
from app.models.analysis import ThreatClassification, ProviderStatus

class URLAnalysisRequest(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=512, description="Suspicious URL or Domain")
    consent_external_sharing: bool = Field(
        False,
        description="User consent acknowledging external threat intelligence services may inspect the submitted URL"
    )

class DomainIntelligenceRequest(BaseModel):
    consent_external_sharing: bool = Field(False, description="Consent to passive DNS, RDAP, and TLS metadata queries.")

class ProviderResultSchema(BaseModel):
    provider_name: str
    status: ProviderStatus
    overall_classification: ThreatClassification
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    undetected_count: int = 0
    threat_score: float = 0.0
    threat_details: Optional[Dict[str, Any]] = None
    is_mock_provider: bool = False
    message: Optional[str] = None
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    response_status: Optional[int] = None
    failure_reason: Optional[str] = None

class URLAnalysisResponse(BaseModel):
    indicator: str
    normalized_indicator: str
    overall_classification: ThreatClassification
    threat_score: float  # 0 to 100
    summary: str
    providers: List[ProviderResultSchema]
    created_at: datetime
    existing_community_report_id: Optional[int] = None
    existing_community_status: Optional[str] = None
    risk_assessment: Optional[Dict[str, Any]] = None
    url_features: Optional[Dict[str, Any]] = None
    ml_prediction: Optional[Dict[str, Any]] = None
    scan_assessment_id: Optional[int] = None
    brand_findings: List[Dict[str, Any]] = Field(default_factory=list)
