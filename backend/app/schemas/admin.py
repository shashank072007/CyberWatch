from pydantic import BaseModel, ConfigDict, EmailStr, Field
from datetime import datetime
from typing import Optional, List, Dict, Any
from app.models.user import UserRole
from app.models.report import ModerationStatus, CommunityClassification

class AdminDashboardStats(BaseModel):
    total_users: int
    total_reports: int
    pending_reports: int
    under_review_reports: int
    approved_reports: int
    rejected_reports: int
    total_analyses: int
    flagged_reports: int
    classification_breakdown: Dict[str, int]
    category_breakdown: Dict[str, int]

class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    admin_id: int
    admin_name: str
    admin_email: str
    action: str
    target_type: str
    target_id: Optional[int] = None
    details: Optional[str] = None
    ip_address: Optional[str] = None
    created_at: datetime

class UserAdminView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: EmailStr
    full_name: str
    role: UserRole
    is_active: bool
    created_at: datetime
    reports_submitted: int = 0


class UserStatusUpdate(BaseModel):
    is_active: Optional[bool] = None
    role: Optional[UserRole] = None


class VerifiedBrandCreate(BaseModel):
    brand_name: str = Field(min_length=2, max_length=120)
    official_domain: str = Field(min_length=4, max_length=253)
    legitimate_domains: List[str] = Field(default_factory=list, max_length=20)
    category: Optional[str] = Field(default=None, max_length=80)
    verification_source: str = Field(min_length=10, max_length=500)


class VerifiedBrandUpdate(BaseModel):
    brand_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    official_domain: Optional[str] = Field(default=None, min_length=4, max_length=253)
    legitimate_domains: Optional[List[str]] = Field(default=None, max_length=20)
    category: Optional[str] = Field(default=None, max_length=80)
    verification_source: Optional[str] = Field(default=None, min_length=10, max_length=500)
    is_active: Optional[bool] = None
