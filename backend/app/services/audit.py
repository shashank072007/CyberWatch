import json
from datetime import datetime, timezone
from typing import Optional, Any
from sqlalchemy.orm import Session
from app.models.audit import AdminAuditLog

def log_admin_action(
    db: Session,
    admin_id: int,
    action: str,
    target_type: str,
    target_id: Optional[int] = None,
    details: Optional[Any] = None,
    ip_address: Optional[str] = None
) -> AdminAuditLog:
    """
    Records an administrative action in the security audit log.
    Ensures accountability and non-repudiation for moderation decisions.
    """
    details_str = None
    if details is not None:
        if isinstance(details, (dict, list)):
            details_str = json.dumps(details)
        else:
            details_str = str(details)

    audit_entry = AdminAuditLog(
        admin_id=admin_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details_str,
        ip_address=ip_address,
        created_at=datetime.now(timezone.utc)
    )
    db.add(audit_entry)
    db.flush()
    return audit_entry
