import enum
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime, Enum, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base

class IndicatorType(str, enum.Enum):
    URL = "URL"
    DOMAIN = "DOMAIN"
    IP = "IP"

class ThreatCategory(str, enum.Enum):
    PHISHING = "PHISHING"
    MALWARE = "MALWARE"
    SCAM = "SCAM"
    FAKE_JOB = "FAKE_JOB"
    RANSOMWARE = "RANSOMWARE"
    SUSPICIOUS = "SUSPICIOUS"
    OTHER = "OTHER"

class ModerationStatus(str, enum.Enum):
    PENDING = "PENDING"
    UNDER_REVIEW = "UNDER_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"

class PublicationStatus(str, enum.Enum):
    DRAFT = "DRAFT"
    PUBLISHED = "PUBLISHED"
    ARCHIVED = "ARCHIVED"

class CommunityClassification(str, enum.Enum):
    CONFIRMED_MALICIOUS = "CONFIRMED_MALICIOUS"
    BENIGN = "BENIGN"
    INCONCLUSIVE = "INCONCLUSIVE"

class ThreatReport(Base):
    __tablename__ = "threat_reports"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String(512), index=True, nullable=False)
    indicator_type = Column(Enum(IndicatorType), default=IndicatorType.URL, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    threat_category = Column(Enum(ThreatCategory), default=ThreatCategory.PHISHING, nullable=False)
    
    submitted_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    submission_timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    
    moderation_status = Column(Enum(ModerationStatus), default=ModerationStatus.PENDING, nullable=False, index=True)
    publication_status = Column(Enum(PublicationStatus), default=PublicationStatus.DRAFT, nullable=False, index=True)
    community_classification = Column(Enum(CommunityClassification), nullable=True)
    
    admin_notes = Column(Text, nullable=True)
    reviewed_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    review_timestamp = Column(DateTime, nullable=True)
    
    flag_count = Column(Integer, default=0, nullable=False)
    
    # Relationships
    submitter = relationship("User", back_populates="reports", foreign_keys=[submitted_by_id])
    reviewer = relationship("User", back_populates="reviewed_reports", foreign_keys=[reviewed_by_id])
    analyses = relationship("URLAnalysisResult", back_populates="report", cascade="all, delete-orphan")
    flags = relationship("ReportFlag", back_populates="report", cascade="all, delete-orphan")
