"""Stealth Admin Console routes with 2-factor authentication and immutable audit logs."""

from __future__ import annotations

import hmac
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from config import settings
from security import (
    enforce_rate_limit,
    get_client_ip,
    get_current_user,
    rate_limiter,
    sign_hmac_payload,
    verify_hmac_payload,
)
from storage import store, utc_now_iso

router = APIRouter(prefix="/api/stealth-admin", tags=["admin"])

ADMIN_SESSION_TTL_SECONDS = 900  # 15 minutes short-lived session


class AdminLoginRequest(BaseModel):
    passkey: str = Field(..., min_length=6, max_length=128)


class AccountModerationRequest(BaseModel):
    action: str = Field(..., pattern=r"^(suspend|restore)$")
    reason: str = Field(..., min_length=4, max_length=300)


class ServiceCreateAdminRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=160)
    category: str = Field(..., min_length=2, max_length=80)
    location: str = Field(..., min_length=2, max_length=120)
    country_code: str = Field(default="IN", min_length=2, max_length=4)
    phone: Optional[str] = Field(default=None, max_length=30)
    email: Optional[str] = Field(default=None, max_length=254)
    official_website: Optional[str] = Field(default=None, max_length=300)
    verification_status: str = Field(
        default="pending_review", pattern=r"^(verified|pending_review|unverified)$"
    )


def _require_admin_configured() -> None:
    if not settings.admin_configured:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found.",
        )


def _log_admin_action(admin_uid: str, action: str, target_type: str, target_id: str, metadata: Dict[str, Any]) -> None:
    store.insert(
        "ws_admin_audit_logs",
        {
            "admin_uid": admin_uid,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "metadata": metadata,
            "created_at": utc_now_iso(),
        },
    )


async def get_verified_admin_session(
    user: Dict[str, Any] = Depends(get_current_user),
    x_admin_session: Optional[str] = Header(default=None),
) -> str:
    _require_admin_configured()
    uid = user["uid"]
    if uid not in settings.admin_allowed_uids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access denied.")

    payload = verify_hmac_payload(x_admin_session or "", settings.admin_session_secret)
    if not payload or payload.get("exp", 0) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Admin session expired or missing.")
    if not hmac.compare_digest(payload.get("uid", ""), uid):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin session mismatch.")
    return uid


@router.post("/session")
async def admin_login(
    request: Request,
    body: AdminLoginRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    _require_admin_configured()
    uid = user["uid"]
    ip = get_client_ip(request)
    enforce_rate_limit(request, "admin_login", limit=5, window_seconds=300, user_id=uid)

    if uid not in settings.admin_allowed_uids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access denied.")

    if not hmac.compare_digest(body.passkey, settings.admin_passkey):
        ok, _ = rate_limiter.check(f"admin_fail:{ip}:{uid}", limit=3, window_seconds=900)
        if not ok:
            rate_limiter.lock(f"admin_login:ip:{ip}", 1800)
        _log_admin_action(uid, "admin_login_failed", "admin_session", uid, {"ip": ip})
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid administrator passkey.")

    rate_limiter.reset(f"admin_fail:{ip}:{uid}")
    exp = int(time.time()) + ADMIN_SESSION_TTL_SECONDS
    token = sign_hmac_payload({"uid": uid, "exp": exp}, settings.admin_session_secret)
    _log_admin_action(uid, "admin_login_success", "admin_session", uid, {"exp": exp})
    return {"admin_session_token": token, "expires_in_seconds": ADMIN_SESSION_TTL_SECONDS}


@router.get("/overview")
async def admin_overview(
    request: Request,
    admin_uid: str = Depends(get_verified_admin_session),
):
    enforce_rate_limit(request, "admin_read", limit=60, window_seconds=60, user_id=admin_uid)
    reports = store.select("ws_reports", order_desc="created_at", limit=50)
    services = store.select("ws_support_services", order_desc="created_at")
    audit_logs = store.select("ws_admin_audit_logs", order_desc="created_at", limit=50)
    # Only expose non-sensitive account metadata (never live coordinates or conversations)
    accounts = [
        {
            "uid": a["uid"],
            "email": a.get("email"),
            "account_status": a.get("account_status"),
            "email_verified": a.get("email_verified"),
            "profile_completed": a.get("profile_completed"),
            "created_at": a.get("created_at"),
        }
        for a in store.select("ws_accounts", order_desc="created_at", limit=100)
    ]
    return {
        "accounts": accounts,
        "reports": reports,
        "services": services,
        "audit_logs": audit_logs,
    }


@router.post("/accounts/{target_uid}/moderate")
async def admin_moderate_account(
    request: Request,
    target_uid: str,
    body: AccountModerationRequest,
    admin_uid: str = Depends(get_verified_admin_session),
):
    enforce_rate_limit(request, "admin_write", limit=20, window_seconds=60, user_id=admin_uid)
    new_status = "suspended" if body.action == "suspend" else "active"
    updated = store.update(
        "ws_accounts",
        {"uid": target_uid},
        {"account_status": new_status, "updated_at": utc_now_iso()},
    )
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    _log_admin_action(admin_uid, f"account_{body.action}", "ws_accounts", target_uid, {"reason": body.reason})
    return {"uid": target_uid, "account_status": new_status}


@router.post("/services")
async def admin_add_service(
    request: Request,
    body: ServiceCreateAdminRequest,
    admin_uid: str = Depends(get_verified_admin_session),
):
    enforce_rate_limit(request, "admin_write", limit=20, window_seconds=60, user_id=admin_uid)
    svc = store.insert(
        "ws_support_services",
        {
            "name": body.name.strip(),
            "category": body.category.strip(),
            "location": body.location.strip(),
            "country_code": body.country_code.upper(),
            "phone": body.phone,
            "email": body.email,
            "official_website": body.official_website,
            "verification_status": body.verification_status,
            "verified_by": admin_uid if body.verification_status == "verified" else None,
            "last_verified_at": utc_now_iso() if body.verification_status == "verified" else None,
        },
    )
    _log_admin_action(admin_uid, "service_created", "ws_support_services", svc["id"], {"name": svc["name"]})
    return {"service": svc}
