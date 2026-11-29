from fastapi import APIRouter
from app.api.v1.auth import router as auth_router
from app.api.v1.users import router as users_router
from app.api.v1.analysis import router as analysis_router
from app.api.v1.reports import router as reports_router
from app.api.v1.admin import router as admin_router

api_router = APIRouter()
api_router.include_router(auth_router)
api_router.include_router(users_router)
api_router.include_router(analysis_router)
api_router.include_router(reports_router)
api_router.include_router(admin_router)

__all__ = ["api_router"]
