from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base

class AdminAuditLog(Base):
    __tablename__ = "admin_audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    admin_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    action = Column(String(64), nullable=False)  # e.g., REPORT_APPROVED, REPORT_REJECTED
    target_type = Column(String(32), nullable=False)  # REPORT, USER, SYSTEM
    target_id = Column(Integer, nullable=True)
    details = Column(Text, nullable=True)  # Structured description or JSON
    ip_address = Column(String(45), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)

    # Relationships
    admin = relationship("User", back_populates="audit_logs")
