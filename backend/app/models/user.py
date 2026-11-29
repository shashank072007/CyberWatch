import enum
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Enum
from sqlalchemy.orm import relationship
from app.database import Base

class UserRole(str, enum.Enum):
    USER = "USER"
    ADMIN = "ADMIN"

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(Enum(UserRole), default=UserRole.USER, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc), nullable=False)

    # Relationships
    reports = relationship("ThreatReport", back_populates="submitter", foreign_keys="ThreatReport.submitted_by_id")
    reviewed_reports = relationship("ThreatReport", back_populates="reviewer", foreign_keys="ThreatReport.reviewed_by_id")
    analyses = relationship("URLAnalysisResult", back_populates="user")
    audit_logs = relationship("AdminAuditLog", back_populates="admin")
    report_flags = relationship("ReportFlag", back_populates="user", cascade="all, delete-orphan")
