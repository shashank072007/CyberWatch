import time
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import engine
from app.api.v1 import api_router

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("cyberwatch")

# Security Headers Middleware
class SecurityHeadersMiddleware:
    """Pure ASGI middleware avoids buffering response bodies in a second task."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_security_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend([
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"x-xss-protection", b"1; mode=block"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"content-security-policy", b"default-src 'self'; frame-ancestors 'none';"),
                ])
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_security_headers)

@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.ENVIRONMENT.lower() == "production":
        if settings.SECRET_KEY.startswith("development-only") or len(settings.SECRET_KEY) < 32:
            raise RuntimeError("Set a unique SECRET_KEY of at least 32 characters before running in production.")
        if not settings.DATABASE_URL.startswith(("postgresql://", "postgresql+psycopg://")):
            raise RuntimeError("Production requires a persistent PostgreSQL DATABASE_URL.")
        if not settings.CORS_ORIGINS or any(not origin.startswith("https://") or origin == "https://*" for origin in settings.CORS_ORIGINS):
            raise RuntimeError("Production CORS_ORIGINS must contain only exact HTTPS frontend origins.")
    logger.info("CyberWatch API starting; apply Alembic migrations before deployment.")
    yield
    logger.info("Shutting down CyberWatch platform.")

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Community-Driven Cyber Threat Intelligence & Early Warning REST API",
    version=settings.VERSION,
    lifespan=lifespan,
    docs_url=None if settings.ENVIRONMENT.lower() == "production" else "/docs",
    redoc_url=None if settings.ENVIRONMENT.lower() == "production" else "/redoc"
)

# Register Security Headers
app.add_middleware(SecurityHeadersMiddleware)

# Register CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global safe error handler (prevents leaking internal stack traces)
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled exception on %s %s (%s)", request.method, request.url.path, type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred. The incident has been recorded."}
    )

# Include API Router
app.include_router(api_router, prefix=settings.API_V1_STR)

@app.get("/", tags=["Health"])
def root():
    return {
        "platform": settings.PROJECT_NAME,
        "title": settings.PROJECT_TITLE,
        "version": settings.VERSION,
        "status": "OPERATIONAL",
        "docs_url": "/docs"
    }

@app.get("/health", tags=["Health"])
def health_check():
    from sqlalchemy import text
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(status_code=503, content={"status": "UNHEALTHY", "database": "UNAVAILABLE"})
    return {
        "status": "HEALTHY",
        "timestamp": time.time(),
        "database": "CONNECTED"
    }
