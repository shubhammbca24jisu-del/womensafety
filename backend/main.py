"""FastAPI application entrypoint for WomenSafe AI."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import settings
from routes_admin import router as admin_router
from routes_auth import router as auth_router
from routes_safety import router as safety_router
from security import SecurityHeadersMiddleware

app = FastAPI(
    title="WomenSafe AI API",
    version="1.0.0",
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Admin-Session"],
)

app.include_router(auth_router)
app.include_router(safety_router)
app.include_router(admin_router)


@app.get("/api/health")
async def health_check():
    return {
        "status": "ok",
        "mode": "cloud" if settings.supabase_configured and settings.firebase_configured else "demo_compatible",
        "capabilities": {
            "firebase_auth": settings.firebase_configured,
            "supabase_db": settings.supabase_configured,
            "email_delivery": settings.email_configured,
            "sms_delivery": settings.sms_configured,
            "ai_assistant": settings.ai_configured,
            "stealth_admin": settings.admin_configured,
        },
    }
