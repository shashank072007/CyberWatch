import sys
import argparse
import secrets
from datetime import datetime, timezone
from app.database import SessionLocal, Base, engine
from app.models.user import User, UserRole
from app.models.report import (
    ThreatReport, IndicatorType, ThreatCategory,
    ModerationStatus, PublicationStatus, CommunityClassification
)
from app.models.analysis import URLAnalysisResult, ThreatClassification, ProviderStatus
from app.models.audit import AdminAuditLog
from app.models.source import ThreatIntelSource
from app.services.auth import get_password_hash
from app.config import settings

def init_db():
    print("Creating database tables...")
    Base.metadata.create_all(bind=engine)
    print("Database tables initialized successfully.")

def bootstrap_admin(email: str = None, password: str = None, name: str = None):
    init_db()
    db = SessionLocal()
    try:
        admin_email = (email or settings.ADMIN_EMAIL).lower().strip()
        admin_pass = password or settings.ADMIN_PASSWORD
        admin_name = name or settings.ADMIN_NAME
        if not admin_pass:
            raise ValueError("Set ADMIN_PASSWORD in the backend environment before bootstrapping an administrator.")

        existing = db.query(User).filter(User.email == admin_email).first()
        if existing:
            existing.role = UserRole.ADMIN
            existing.is_active = True
            existing.hashed_password = get_password_hash(admin_pass)
            db.commit()
            print(f"[CyberWatch Bootstrap] Existing user {admin_email} promoted to ADMIN with updated password.")
            return

        admin = User(
            full_name=admin_name,
            email=admin_email,
            hashed_password=get_password_hash(admin_pass),
            role=UserRole.ADMIN,
            is_active=True
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)

        # Log bootstrap action
        audit = AdminAuditLog(
            admin_id=admin.id,
            action="SYSTEM_BOOTSTRAP_ADMIN",
            target_type="USER",
            target_id=admin.id,
            details=f"Bootstrapped administrator account for {admin_email}",
            created_at=datetime.now(timezone.utc)
        )
        db.add(audit)
        db.commit()

        print("=====================================================")
        print(" [CyberWatch] Initial Administrator Bootstrapped!")
        print(f" Email:    {admin_email}")
        print(" Password: configured securely; it is not displayed.")
        print(" Role:     ADMIN")
        print("=====================================================")
    finally:
        db.close()

def seed_demo_data():
    if settings.ENVIRONMENT.lower() == "production":
        raise RuntimeError("Demo data cannot be seeded in production.")
    bootstrap_admin()
    db = SessionLocal()
    try:
        admin = db.query(User).filter(User.role == UserRole.ADMIN).first()
        
        # Create normal demo user
        demo_user = db.query(User).filter(User.email == "analyst@cyberwatch.org").first()
        if not demo_user:
            demo_user = User(
                full_name="Sarah Chen (Cyber Analyst)",
                email="analyst@cyberwatch.org",
                hashed_password=get_password_hash(secrets.token_urlsafe(32)),
                role=UserRole.USER,
                is_active=True
            )
            db.add(demo_user)
            db.commit()
            db.refresh(demo_user)

        # Check if sample reports already exist
        count = db.query(ThreatReport).count()
        if count > 0:
            print(f"Database already contains {count} threat reports. Skipping sample seed.")
            return

        print("Seeding sample threat intelligence reports...")
        sample_reports = [
            {
                "indicator": "https://secure-login-paypal-verify.account-update.xyz/login.php",
                "indicator_type": IndicatorType.URL,
                "title": "Credential Harvester Posing as PayPal Security Notification",
                "description": "Received an SMS phishing alert claiming my PayPal account was suspended. The link leads to a cloned PayPal login portal capturing email, password, and credit card CVV.",
                "threat_category": ThreatCategory.PHISHING,
                "moderation_status": ModerationStatus.APPROVED,
                "publication_status": PublicationStatus.PUBLISHED,
                "community_classification": CommunityClassification.CONFIRMED_MALICIOUS,
                "admin_notes": "Confirmed phishing infrastructure. Multiple VirusTotal heuristics flag fake certificate and domain spoofing.",
                "flag_count": 0,
                "malicious": 14,
                "suspicious": 6,
                "score": 88.0,
                "classification": ThreatClassification.POTENTIALLY_MALICIOUS
            },
            {
                "indicator": "https://dhl-express-parcel-tracking.delivery-status.click/download/invoice.exe",
                "indicator_type": IndicatorType.URL,
                "title": "Fake DHL Package Notification Distributing Trojan Dropper",
                "description": "Malicious email campaign posing as DHL parcel tracking. Directs recipient to download an executable masquerading as a shipping receipt.",
                "threat_category": ThreatCategory.MALWARE,
                "moderation_status": ModerationStatus.APPROVED,
                "publication_status": PublicationStatus.PUBLISHED,
                "community_classification": CommunityClassification.CONFIRMED_MALICIOUS,
                "admin_notes": "URLhaus lists payload as AgentTesla infostealer. Immediate danger.",
                "flag_count": 1,
                "malicious": 22,
                "suspicious": 3,
                "score": 96.0,
                "classification": ThreatClassification.POTENTIALLY_MALICIOUS
            },
            {
                "indicator": "https://remote-careers-global-tech.work/apply",
                "indicator_type": IndicatorType.URL,
                "title": "Remote Employment Scam Demanding Upfront Equipment Fee",
                "description": "Telegram recruitment campaign offering $80/hr data entry jobs. Applicants are directed to submit personal identification and deposit $250 for home office equipment.",
                "threat_category": ThreatCategory.FAKE_JOB,
                "moderation_status": ModerationStatus.APPROVED,
                "publication_status": PublicationStatus.PUBLISHED,
                "community_classification": CommunityClassification.CONFIRMED_MALICIOUS,
                "admin_notes": "Classic advance-fee recruitment fraud. Domain registered 48 hours ago.",
                "flag_count": 0,
                "malicious": 4,
                "suspicious": 5,
                "score": 65.0,
                "classification": ThreatClassification.POTENTIALLY_MALICIOUS
            },
            {
                "indicator": "https://verify-account-security-notice.top/auth",
                "indicator_type": IndicatorType.URL,
                "title": "Suspicious Account Verification Landing Page",
                "description": "Spotted in a batch of spam emails. Mimics a corporate SSO login page with obscured source code and redirection scripts.",
                "threat_category": ThreatCategory.SUSPICIOUS,
                "moderation_status": ModerationStatus.PENDING,
                "publication_status": PublicationStatus.DRAFT,
                "community_classification": None,
                "admin_notes": None,
                "flag_count": 0,
                "malicious": 2,
                "suspicious": 7,
                "score": 42.0,
                "classification": ThreatClassification.SUSPICIOUS
            },
            {
                "indicator": "https://developer.mozilla.org/en-US/docs/Web/Security",
                "indicator_type": IndicatorType.URL,
                "title": "MDN Web Docs Security Guidelines",
                "description": "Legitimate documentation resource mistakenly submitted by user checking the platform.",
                "threat_category": ThreatCategory.OTHER,
                "moderation_status": ModerationStatus.APPROVED,
                "publication_status": PublicationStatus.PUBLISHED,
                "community_classification": CommunityClassification.BENIGN,
                "admin_notes": "Official Mozilla developer documentation. Completely harmless.",
                "flag_count": 0,
                "malicious": 0,
                "suspicious": 0,
                "score": 0.0,
                "classification": ThreatClassification.NO_THREAT_DETECTED
            }
        ]

        for s in sample_reports:
            rep = ThreatReport(
                indicator=s["indicator"],
                indicator_type=s["indicator_type"],
                title=s["title"],
                description=s["description"],
                threat_category=s["threat_category"],
                submitted_by_id=demo_user.id,
                submission_timestamp=datetime.now(timezone.utc),
                moderation_status=s["moderation_status"],
                publication_status=s["publication_status"],
                community_classification=s["community_classification"],
                admin_notes=s["admin_notes"],
                reviewed_by_id=admin.id if s["moderation_status"] == ModerationStatus.APPROVED else None,
                review_timestamp=datetime.now(timezone.utc) if s["moderation_status"] == ModerationStatus.APPROVED else None,
                flag_count=s["flag_count"]
            )
            db.add(rep)
            db.commit()
            db.refresh(rep)

            # Add associated analysis result
            analysis = URLAnalysisResult(
                indicator=s["indicator"],
                report_id=rep.id,
                user_id=demo_user.id,
                provider="CyberWatch Demo Fixture",
                overall_classification=s["classification"],
                malicious_count=s["malicious"],
                suspicious_count=s["suspicious"],
                harmless_count=12,
                undetected_count=45,
                threat_score=s["score"],
                threat_details='{"demo_seeded": true, "category": "' + s["threat_category"].value + '"}',
                is_mock_provider=True,
                provider_status=ProviderStatus.SUCCESS,
                created_at=datetime.now(timezone.utc)
            )
            db.add(analysis)

        db.commit()
        print("Sample data successfully seeded! CyberWatch now contains realistic threat intelligence reports.")
    finally:
        db.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberWatch Platform CLI Management")
    subparsers = parser.add_subparsers(dest="command")

    init_parser = subparsers.add_parser("init-db", help="Initialize database schema tables")
    admin_parser = subparsers.add_parser("bootstrap-admin", help="Bootstrap initial administrator account")
    admin_parser.add_argument("--email", help="Administrator email")
    admin_parser.add_argument("--name", help="Administrator full name")
    seed_parser = subparsers.add_parser("seed-data", help="Seed sample threat reports and demo users")

    args = parser.parse_args()

    if args.command == "init-db":
        init_db()
    elif args.command == "bootstrap-admin":
        bootstrap_admin(args.email, None, args.name)
    elif args.command == "seed-data":
        seed_demo_data()
    else:
        parser.print_help()
