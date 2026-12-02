from pydantic import BaseModel, ConfigDict, Field
from datetime import datetime
from typing import Optional, List, Any, Dict
from app.models.report import IndicatorType, ThreatCategory, ModerationStatus, PublicationStatus, CommunityClassification
from app.schemas.analysis import ProviderResultSchema

class ReportCreate(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=512, description="Target URL, domain or IP")
    indicator_type: IndicatorType = Field(default=IndicatorType.URL)
    title: str = Field(..., min_length=5, max_length=200, description="Brief summary of threat")
    description: str = Field(..., min_length=10, max_length=3000, description="Detailed explanation of why it is suspicious")
    threat_category: ThreatCategory = Field(default=ThreatCategory.PHISHING)
    scan_assessment_id: Optional[int] = Field(default=None, gt=0, description="Attach an existing assessment owned by the submitter")
    run_live_analysis: bool = Field(default=True, description="Execute threat intelligence scan upon submission")
    consent_external_sharing: bool = Field(default=False, description="Consent to share the indicator with external threat providers")

class AnalysisSummary(BaseModel):
    overall_classification: str
    threat_score: float
    providers_summary: List[Dict[str, Any]]
    analyzed_at: datetime

class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    indicator: str
    indicator_type: IndicatorType
    title: str
    description: str
    threat_category: ThreatCategory
    submitted_by_id: int
    submitted_by_name: str
    submission_timestamp: datetime
    moderation_status: ModerationStatus
    publication_status: PublicationStatus
    community_classification: Optional[CommunityClassification] = None
    admin_notes: Optional[str] = None
    reviewed_by_id: Optional[int] = None
    reviewer_name: Optional[str] = None
    review_timestamp: Optional[datetime] = None
    flag_count: int = 0
    analyses: List[Dict[str, Any]] = Field(default_factory=list)

class ReportModerationUpdate(BaseModel):
    moderation_status: ModerationStatus
    community_classification: Optional[CommunityClassification] = None
    admin_notes: Optional[str] = Field(None, max_length=1000)

class ReportFlagRequest(BaseModel):
    reason: Optional[str] = Field(None, max_length=500)

class ReportUpdate(BaseModel):
    indicator: Optional[str] = Field(None, min_length=3, max_length=512)
    title: Optional[str] = Field(None, min_length=5, max_length=200)
    description: Optional[str] = Field(None, min_length=10, max_length=3000)
    threat_category: Optional[ThreatCategory] = None
