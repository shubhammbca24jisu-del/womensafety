"""Stealth Admin Console routes with Firebase identity, salted passkey, TOTP 2FA, HttpOnly cookie sessions, and immutable audit logs."""

from __future__ import annotations

import hmac
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from config import settings
from routes_auth import enforce_account_lifecycle
from security import (
    decrypt_admin_secret,
    encrypt_admin_secret,
    enforce_rate_limit,
    generate_totp_secret,
    get_client_ip,
    get_current_user,
    get_totp_provisioning_uri,
    rate_limiter,
    sign_hmac_payload,
    verify_admin_passkey,
    verify_hmac_payload,
    verify_totp_code,
)
from storage import store, utc_now_iso

router = APIRouter(prefix="/api/stealth-admin", tags=["admin"])

ADMIN_SESSION_COOKIE = "ws_admin_session"
ADMIN_SESSION_TTL_SECONDS = 900  # 15 minutes short-lived session
ADMIN_SETUP_TTL_SECONDS = 300  # 5 minutes for initial TOTP QR enrollment


class AdminLoginRequest(BaseModel):
    passkey: str = Field(..., min_length=6, max_length=128)
    totp_code: Optional[str] = Field(default=None, max_length=6)


class AdminTotpConfirmRequest(BaseModel):
    setup_token: str = Field(..., min_length=10, max_length=2048)
    totp_code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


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


def _is_https_request(request: Request) -> bool:
    return (
        settings.is_production
        or request.headers.get("x-forwarded-proto") == "https"
        or request.url.scheme == "https"
    )


def _set_admin_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        key=ADMIN_SESSION_COOKIE,
        value=token,
        max_age=ADMIN_SESSION_TTL_SECONDS,
        httponly=True,
        secure=_is_https_request(request),
        samesite="strict",
        path="/api/stealth-admin",
    )


def _clear_admin_cookie(request: Request, response: Response) -> None:
    response.delete_cookie(
        key=ADMIN_SESSION_COOKIE,
        path="/api/stealth-admin",
        httponly=True,
        secure=_is_https_request(request),
        samesite="strict",
    )


def _require_authorized_admin_identity(request: Request, user: Dict[str, Any]) -> str:
    uid = user["uid"]
    if not user.get("email_verified", False):
        _log_admin_action(uid, "admin_login_unverified_email", "admin_session", uid, {"ip": get_client_ip(request)})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Verified administrator email is required.")
    if uid not in settings.admin_allowed_uids:
        _log_admin_action(uid, "admin_login_unauthorized_uid", "admin_session", uid, {"ip": get_client_ip(request)})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access denied.")
    return uid


def _record_admin_failure(ip: str, uid: str, action: str, reason: str) -> None:
    ok, _ = rate_limiter.check(f"admin_fail:{ip}:{uid}", limit=3, window_seconds=900)
    if not ok:
        rate_limiter.lock(f"admin_login:ip:{ip}", 1800)
        rate_limiter.lock(f"admin_login:user:{uid}", 900)
    _log_admin_action(uid, action, "admin_session", uid, {"ip": ip, "reason": reason})


def _issue_admin_session(request: Request, response: Response, uid: str) -> Dict[str, Any]:
    now = int(time.time())
    exp = now + ADMIN_SESSION_TTL_SECONDS
    jti = secrets.token_hex(16)
    expires_iso = datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()
    store.insert(
        "ws_admin_sessions",
        {
            "jti": jti,
            "uid": uid,
            "revoked": False,
            "expires_at": expires_iso,
        },
    )
    token = sign_hmac_payload({"uid": uid, "jti": jti, "exp": exp}, settings.admin_session_secret)
    _set_admin_cookie(request, response, token)
    _log_admin_action(uid, "admin_login_success", "admin_session", uid, {"jti": jti[:8], "exp": exp})
    return {
        "authenticated": True,
        "expires_in_seconds": ADMIN_SESSION_TTL_SECONDS,
        "totp_verified": True,
    }


async def get_verified_admin_session(
    request: Request,
    user: Dict[str, Any] = Depends(get_current_user),
) -> str:
    _require_admin_configured()
    uid = _require_authorized_admin_identity(request, user)

    raw_cookie = request.cookies.get(ADMIN_SESSION_COOKIE) or ""
    payload = verify_hmac_payload(raw_cookie, settings.admin_session_secret)
    if not payload or payload.get("exp", 0) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Admin session expired or missing.")
    if not hmac.compare_digest(payload.get("uid", ""), uid):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin session mismatch.")

    jti = payload.get("jti", "")
    session_rec = store.get_one("ws_admin_sessions", {"jti": jti}) if jti else None
    if not session_rec or session_rec.get("revoked") or session_rec.get("uid") != uid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Admin session has been revoked.")
    try:
        exp_dt = datetime.fromisoformat(session_rec["expires_at"].replace("Z", "+00:00"))
        if datetime.now(timezone.utc) >= exp_dt:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Admin session expired.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid admin session.")
    return uid


@router.post("/session")
async def admin_login(
    request: Request,
    response: Response,
    body: AdminLoginRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    _require_admin_configured()
    ip = get_client_ip(request)
    enforce_rate_limit(request, "admin_login", limit=5, window_seconds=300, user_id=user["uid"])
    uid = _require_authorized_admin_identity(request, user)

    if not verify_admin_passkey(body.passkey, settings.admin_passkey_hash):
        _record_admin_failure(ip, uid, "admin_login_failed", "invalid_passkey")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid administrator passkey.")

    cred = store.get_one("ws_admin_credentials", {"uid": uid})
    env_secret = settings.admin_totp_secret
    secret_b32: Optional[str] = None

    if env_secret:
        secret_b32 = env_secret
    elif cred and cred.get("totp_enabled") and cred.get("totp_secret_enc"):
        secret_b32 = decrypt_admin_secret(cred["totp_secret_enc"], settings.admin_session_secret)
        if not secret_b32:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Stored administrator 2FA credential could not be decrypted.",
            )

    if not secret_b32:
        pending_secret = generate_totp_secret()
        secret_enc = encrypt_admin_secret(pending_secret, settings.admin_session_secret)
        setup_token = sign_hmac_payload(
            {
                "uid": uid,
                "purpose": "admin_totp_setup",
                "secret_enc": secret_enc,
                "exp": int(time.time()) + ADMIN_SETUP_TTL_SECONDS,
            },
            settings.admin_session_secret,
        )
        account_name = user.get("email") or uid
        otpauth_uri = get_totp_provisioning_uri(pending_secret, account_name, settings.admin_totp_issuer)
        _log_admin_action(uid, "admin_totp_setup_initiated", "admin_credentials", uid, {"ip": ip})
        return {
            "authenticated": False,
            "status": "totp_setup_required",
            "setup_token": setup_token,
            "otpauth_uri": otpauth_uri,
            "manual_secret": pending_secret,
            "expires_in_seconds": ADMIN_SETUP_TTL_SECONDS,
        }

    totp_code = (body.totp_code or "").strip()
    if not totp_code:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="6-digit authenticator code is required.",
        )

    last_step = int((cred or {}).get("last_totp_step") or 0)
    matched_step = verify_totp_code(secret_b32, totp_code, last_used_step=last_step)
    if matched_step is None:
        _record_admin_failure(ip, uid, "admin_totp_failed", "invalid_or_replayed_totp")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or already-used authenticator code.",
        )

    now_iso = utc_now_iso()
    if env_secret and not cred:
        store.upsert(
            "ws_admin_credentials",
            {
                "uid": uid,
                "totp_secret_enc": None,
                "totp_enabled": True,
                "last_totp_step": matched_step,
                "enrolled_at": now_iso,
                "updated_at": now_iso,
            },
            on_conflict="uid",
        )
    else:
        store.update(
            "ws_admin_credentials",
            {"uid": uid},
            {"last_totp_step": matched_step, "updated_at": now_iso},
        )

    rate_limiter.reset(f"admin_fail:{ip}:{uid}")
    return _issue_admin_session(request, response, uid)


@router.post("/totp/confirm")
async def admin_confirm_totp_setup(
    request: Request,
    response: Response,
    body: AdminTotpConfirmRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    _require_admin_configured()
    ip = get_client_ip(request)
    enforce_rate_limit(request, "admin_totp_confirm", limit=5, window_seconds=300, user_id=user["uid"])
    uid = _require_authorized_admin_identity(request, user)

    existing = store.get_one("ws_admin_credentials", {"uid": uid})
    if settings.admin_totp_secret or (existing and existing.get("totp_enabled")):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="TOTP 2FA is already configured for this administrator.",
        )

    payload = verify_hmac_payload(body.setup_token, settings.admin_session_secret)
    if (
        not payload
        or payload.get("exp", 0) < int(time.time())
        or payload.get("purpose") != "admin_totp_setup"
        or not hmac.compare_digest(payload.get("uid", ""), uid)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TOTP setup challenge is invalid or expired.",
        )

    secret_b32 = decrypt_admin_secret(payload.get("secret_enc", ""), settings.admin_session_secret)
    if not secret_b32:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid setup payload.")

    matched_step = verify_totp_code(secret_b32, body.totp_code, last_used_step=0)
    if matched_step is None:
        _record_admin_failure(ip, uid, "admin_totp_setup_failed", "invalid_totp_on_enroll")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid 6-digit verification code. Check your device clock and try again.",
        )

    now_iso = utc_now_iso()
    store.upsert(
        "ws_admin_credentials",
        {
            "uid": uid,
            "totp_secret_enc": encrypt_admin_secret(secret_b32, settings.admin_session_secret),
            "totp_enabled": True,
            "last_totp_step": matched_step,
            "enrolled_at": now_iso,
            "updated_at": now_iso,
        },
        on_conflict="uid",
    )
    _log_admin_action(uid, "admin_totp_enrolled", "admin_credentials", uid, {"ip": ip})
    rate_limiter.reset(f"admin_fail:{ip}:{uid}")
    return _issue_admin_session(request, response, uid)


@router.post("/logout")
async def admin_logout(
    request: Request,
    response: Response,
    user: Dict[str, Any] = Depends(get_current_user),
):
    _require_admin_configured()
    uid = _require_authorized_admin_identity(request, user)
    raw_cookie = request.cookies.get(ADMIN_SESSION_COOKIE) or ""
    payload = verify_hmac_payload(raw_cookie, settings.admin_session_secret)
    if payload and hmac.compare_digest(payload.get("uid", ""), uid) and payload.get("jti"):
        store.update("ws_admin_sessions", {"jti": payload["jti"], "uid": uid}, {"revoked": True})
        _log_admin_action(uid, "admin_logout", "admin_session", uid, {"jti": payload["jti"][:8]})
    _clear_admin_cookie(request, response)
    return {"logged_out": True}


@router.get("/overview")
async def admin_overview(
    request: Request,
    admin_uid: str = Depends(get_verified_admin_session),
):
    enforce_rate_limit(request, "admin_read", limit=60, window_seconds=60, user_id=admin_uid)
    reports = store.select("ws_reports", order_desc="created_at", limit=50)
    services = store.select("ws_support_services", order_desc="created_at")
    audit_logs = store.select("ws_admin_audit_logs", order_desc="created_at", limit=50)
    # Enforce lifecycle expirations and expose non-sensitive account metadata only
    accounts = []
    for raw_acc in store.select("ws_accounts", order_desc="created_at", limit=100):
        a = enforce_account_lifecycle(raw_acc["uid"], raw_acc) or raw_acc
        accounts.append(
            {
                "uid": a["uid"],
                "email": a.get("email"),
                "account_status": a.get("account_status"),
                "account_tier": a.get("account_tier", "permanent"),
                "trial_expires_at": a.get("trial_expires_at"),
                "email_verified": a.get("email_verified"),
                "profile_completed": a.get("profile_completed"),
                "created_at": a.get("created_at"),
            }
        )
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
