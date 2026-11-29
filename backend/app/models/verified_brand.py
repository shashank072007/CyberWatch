from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text

from app.database import Base


class VerifiedBrand(Base):
    __tablename__ = "verified_brands"
    id = Column(Integer, primary_key=True)
    brand_name = Column(String(120), nullable=False)
    official_domain = Column(String(253), nullable=False, unique=True, index=True)
    legitimate_domains = Column(Text, nullable=False, default="[]")
    category = Column(String(80), nullable=True)
    verification_source = Column(String(500), nullable=False)
    verified_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    is_active = Column(Boolean, nullable=False, default=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    __table_args__ = (Index("ix_verified_brands_active_name", "is_active", "brand_name"),)
