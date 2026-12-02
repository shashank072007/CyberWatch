import json
from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


class ScanAssessment(Base):
    """One assessment envelope groups the per-provider records created by a single scan."""
    __tablename__ = "scan_assessments"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    normalized_indicator = Column(String(512), nullable=False)
    risk_score = Column(Float, nullable=True)
    risk_classification = Column(String(24), nullable=False, default="UNKNOWN")
    algorithm_version = Column(String(64), nullable=False)
    risk_evidence = Column(Text, nullable=False, default="{}")
    url_features = Column(Text, nullable=False, default="{}")
    ml_prediction = Column(Text, nullable=False, default="{}")
    domain_intelligence = Column(Text, nullable=True)
    brand_findings = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    provider_results = relationship("URLAnalysisResult", back_populates="assessment")
    user = relationship("User")

    __table_args__ = (Index("ix_scan_assessments_user_created", "user_id", "created_at"),)


def latest_report_risk(report):
    assessments = [row.assessment for row in report.analyses if row.assessment is not None]
    if assessments:
        return json.loads(max(assessments, key=lambda item: item.id).risk_evidence)
    return None
