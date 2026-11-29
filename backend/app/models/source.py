from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text
from app.database import Base

class ThreatIntelSource(Base):
    __tablename__ = "threat_intel_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), unique=True, nullable=False)
    is_enabled = Column(Boolean, default=True, nullable=False)
    api_status = Column(String(32), default="OPERATIONAL", nullable=False)  # OPERATIONAL, KEY_MISSING, DEGRADED, OFFLINE
    last_checked = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    notes = Column(Text, nullable=True)
