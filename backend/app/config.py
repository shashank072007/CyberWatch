from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import field_validator
from typing import List, Optional

try:
    import email_validator
    email_validator.CHECK_DELIVERABILITY = False
except ImportError:
    pass

class Settings(BaseSettings):
    PROJECT_NAME: str = "CyberWatch"
    PROJECT_TITLE: str = "A Community-Driven Cyber Threat Intelligence and Early Warning Platform"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Security & Auth
    SECRET_KEY: str = "development-only-change-this-secret-before-deployment"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours
    
    # Database
    DATABASE_URL: str = "sqlite:///./cyberwatch.db"

    @field_validator("DATABASE_URL")
    @classmethod
    def select_postgres_driver(cls, url: str) -> str:
        for prefix in ("postgresql://", "postgres://"):
            if url.startswith(prefix):
                return "postgresql+psycopg://" + url[len(prefix):]
        return url
    
    # CORS
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]
    
    # External Threat Intelligence APIs
    VIRUSTOTAL_API_KEY: Optional[str] = None
    URLHAUS_API_KEY: Optional[str] = None
    ABUSEIPDB_API_KEY: Optional[str] = None
    
    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 30
    
    # Admin Bootstrap Defaults
    ADMIN_EMAIL: str = "admin@cyberwatch.org"
    ADMIN_PASSWORD: Optional[str] = None
    ADMIN_NAME: str = "CyberWatch SecOps"

    ENVIRONMENT: str = "development"

    model_config = SettingsConfigDict(env_file=".env", case_sensitive=True, extra="ignore")

settings = Settings()
