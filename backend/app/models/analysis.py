import enum
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Float, Text, Boolean, DateTime, Enum, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base

class ThreatClassification(str, enum.Enum):
    POTENTIALLY_MALICIOUS = "POTENTIALLY_MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    NO_THREAT_DETECTED = "NO_THREAT_DETECTED"
    INCONCLUSIVE = "INCONCLUSIVE"

class ProviderStatus(str, enum.Enum):
    SUCCESS = "SUCCESS"
    RATE_LIMITED = "RATE_LIMITED"
    AUTH_FAILED = "AUTH_FAILED"
    OFFLINE = "OFFLINE"
    KEY_MISSING = "KEY_MISSING"
    ERROR = "ERROR"

class URLAnalysisResult(Base):
    __tablename__ = "url_analysis_results"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String(512), index=True, nullable=False)
    
    report_id = Column(Integer, ForeignKey("threat_reports.id"), nullable=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    scan_assessment_id = Column(Integer, ForeignKey("scan_assessments.id", ondelete="CASCADE"), nullable=True, index=True)
    
    provider = Column(String(64), nullable=False)  # "VirusTotal", "URLhaus", "Aggregated"
    overall_classification = Column(Enum(ThreatClassification), nullable=False)
    
    malicious_count = Column(Integer, default=0, nullable=False)
    suspicious_count = Column(Integer, default=0, nullable=False)
    harmless_count = Column(Integer, default=0, nullable=False)
    undetected_count = Column(Integer, default=0, nullable=False)
    
    threat_score = Column(Float, default=0.0, nullable=False)  # Scale 0 to 100
    threat_details = Column(Text, nullable=True)  # JSON-encoded details
    
    is_mock_provider = Column(Boolean, default=False, nullable=False)
    provider_status = Column(Enum(ProviderStatus), default=ProviderStatus.SUCCESS, nullable=False)
    
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    # Relationships
    report = relationship("ThreatReport", back_populates="analyses")
    user = relationship("User", back_populates="analyses")
    assessment = relationship("ScanAssessment", back_populates="provider_results")
