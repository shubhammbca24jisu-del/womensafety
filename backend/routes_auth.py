"""Authentication, email screening, OTP verification, profile gate, and account lifecycle."""

from __future__ import annotations

import hashlib
import hmac
import logging
import smtplib
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from config import settings
from email_screening import screen_email
from security import (
    enforce_rate_limit,
    generate_otp_code,
    get_current_user,
    rate_limiter,
    sign_hmac_payload,
    verify_hmac_payload,
)
from storage import store, utc_now_iso

logger = logging.getLogger("womensafe.auth")
router = APIRouter(prefix="/api/auth", tags=["auth"])

OTP_EXPIRY_SECONDS = 600  # 10 minutes
TRIAL_ACCOUNT_DAYS = 14


class SessionInitRequest(BaseModel):
    account_tier: str = Field(default="permanent", pattern=r"^(permanent|trial_14d)$")


class EmailScreenRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)


class OtpSendRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)


class OtpVerifyRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    otp: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")
    challenge_token: str = Field(..., min_length=10, max_length=1024)


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    date_of_birth: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    phone: str = Field(..., min_length=7, max_length=20, pattern=r"^\+91\d{10}$")
    preferred_language: str = Field(default="en", min_length=2, max_length=10)
    photo_url: Optional[str] = Field(default=None, max_length=500)
    blood_group: Optional[str] = Field(default=None, max_length=10)
    emergency_notes: Optional[str] = Field(default=None, max_length=600)
    accessibility_needs: Optional[str] = Field(default=None, max_length=400)
    emergency_contact_name: Optional[str] = Field(default=None, max_length=120)
    emergency_contact_relationship: Optional[str] = Field(default=None, max_length=60)
    emergency_contact_phone: Optional[str] = Field(default=None, max_length=13, pattern=r"^\+91\d{10}$")


class DeletionConfirmRequest(BaseModel):
    confirm_phrase: str = Field(..., min_length=6, max_length=30)


async def _deliver_otp_email(recipient: str, otp_code: str) -> str:
    """Deliver OTP using Resend -> SMTP -> Firebase email verification fallback."""
    subject = "Your WomenSafe AI verification code"
    text_body = (
        f"Your WomenSafe AI verification code is: {otp_code}\n\n"
        "This code expires in 10 minutes. Never share this code with anyone."
    )

    if settings.resend_api_key:
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(
                    "https://api.resend.com/emails",
                    headers={"Authorization": f"Bearer {settings.resend_api_key}"},
                    json={
                        "from": settings.resend_from_email,
                        "to": [recipient],
                        "subject": subject,
                        "text": text_body,
                    },
                )
                if resp.status_code < 300:
                    return "resend"
        except Exception as exc:
            logger.warning("Resend delivery failed: %s", type(exc).__name__)

    if settings.smtp_host and settings.smtp_user and settings.smtp_password:
        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = settings.smtp_user
            msg["To"] = recipient
            msg.set_content(text_body)
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=8) as server:
                server.starttls()
                server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
            return "smtp"
        except Exception as exc:
            logger.warning("SMTP delivery failed: %s", type(exc).__name__)

    return "firebase_fallback"


def _compute_profile_complete(account: Dict[str, Any], uid: str) -> bool:
    required_fields = [
        account.get("full_name"),
        account.get("date_of_birth"),
        account.get("email"),
        account.get("phone"),
        account.get("preferred_language"),
    ]
    if not all(bool(v) for v in required_fields):
        return False
    contacts = store.select("ws_emergency_contacts", {"uid": uid})
    return len(contacts) > 0


def _compute_trial_days_remaining(account: Dict[str, Any]) -> Optional[int]:
    if account.get("account_tier") != "trial_14d":
        return None
    trial_exp = account.get("trial_expires_at")
    if not trial_exp:
        return None
    try:
        dt = datetime.fromisoformat(trial_exp.replace("Z", "+00:00"))
        seconds_left = max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
        return (int(seconds_left) + 86399) // 86400 if seconds_left > 0 else 0
    except Exception:
        return None


def enforce_account_lifecycle(uid: str, account: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Enforce 14-day deletion purges and 14-day trial expirations, scrubbing PII on expiry."""
    if not account:
        return None
    now = datetime.now(timezone.utc)
    status_val = account.get("account_status")

    if status_val == "pending_deletion":
        scheduled = account.get("deletion_scheduled_for")
        if scheduled:
            try:
                dt = datetime.fromisoformat(scheduled.replace("Z", "+00:00"))
                if now >= dt:
                    _scrub_account_data(uid, final_status="purged")
                    return store.get_one("ws_accounts", {"uid": uid})
            except Exception:
                pass

    if account.get("account_tier") == "trial_14d" and status_val not in ("purged", "expired"):
        trial_exp = account.get("trial_expires_at")
        if trial_exp:
            try:
                dt = datetime.fromisoformat(trial_exp.replace("Z", "+00:00"))
                if now >= dt:
                    _scrub_account_data(uid, final_status="expired")
                    return store.get_one("ws_accounts", {"uid": uid})
            except Exception:
                pass

    return account


def _scrub_account_data(uid: str, final_status: str = "purged") -> None:
    """Scrub PII and revoke all active sessions/tokens upon purge or trial expiration."""
    store.update(
        "ws_location_sessions",
        {"uid": uid},
        {"is_active": False, "revoked_at": utc_now_iso()},
    )
    store.delete("ws_location_updates", {"uid": uid})
    store.delete("ws_emergency_contacts", {"uid": uid})
    store.delete("ws_safety_preferences", {"uid": uid})
    store.delete("ws_journeys", {"uid": uid})
    store.update(
        "ws_accounts",
        {"uid": uid},
        {
            "email": f"{final_status}-{hashlib.sha256(uid.encode()).hexdigest()[:12]}@purged.invalid",
            "phone": None,
            "full_name": None,
            "date_of_birth": None,
            "photo_url": None,
            "blood_group": None,
            "emergency_notes": None,
            "accessibility_needs": None,
            "account_status": final_status,
            "profile_completed": False,
            "updated_at": utc_now_iso(),
        },
    )


@router.post("/screen-email")
async def api_screen_email(request: Request, body: EmailScreenRequest):
    enforce_rate_limit(request, "email_screen", limit=20, window_seconds=60)
    res = screen_email(body.email, check_mx=True)
    return {
        "valid": res.valid,
        "normalized_email": res.normalized_email,
        "reason": res.reason,
        "suggested_email": res.suggested_email,
        "warnings": res.warnings,
        "mx_checked": res.mx_checked,
    }


@router.post("/otp/send")
async def api_send_otp(request: Request, body: OtpSendRequest):
    enforce_rate_limit(request, "otp_send", limit=5, window_seconds=300)
    screening = screen_email(body.email, check_mx=True)
    if not screening.valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=screening.reason or "Invalid email address.",
        )

    otp_code = generate_otp_code()
    otp_digest = hmac.new(
        settings.otp_hmac_secret.encode("utf-8"),
        f"{screening.normalized_email}:{otp_code}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    challenge = sign_hmac_payload(
        {
            "email": screening.normalized_email,
            "otp_digest": otp_digest,
            "exp": int(time.time()) + OTP_EXPIRY_SECONDS,
        },
        settings.otp_hmac_secret,
    )
    channel = await _deliver_otp_email(screening.normalized_email, otp_code)
    return {
        "challenge_token": challenge,
        "expires_in_seconds": OTP_EXPIRY_SECONDS,
        "delivery_channel": channel,
        "message": (
            "Verification code sent to your email."
            if channel in ("resend", "smtp")
            else "Email provider not configured; use Firebase email verification fallback."
        ),
    }


@router.post("/otp/verify")
async def api_verify_otp(
    request: Request,
    body: OtpVerifyRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "otp_verify", limit=10, window_seconds=300, user_id=uid)

    screening = screen_email(body.email, check_mx=False)
    if not screening.valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification failed. Please check your details.",
        )

    payload = verify_hmac_payload(
        body.challenge_token,
        settings.otp_hmac_secret,
        settings.otp_hmac_previous_secret,
    )
    if not payload or payload.get("exp", 0) < int(time.time()):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification challenge is invalid or expired.",
        )

    if not hmac.compare_digest(payload.get("email", ""), screening.normalized_email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification failed.",
        )

    candidate_digest = hmac.new(
        settings.otp_hmac_secret.encode("utf-8"),
        f"{screening.normalized_email}:{body.otp}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(candidate_digest, payload.get("otp_digest", "")):
        # Brute-force protection: lock after repeated failures
        ok, _ = rate_limiter.check(f"otp_fail:{uid}", limit=5, window_seconds=600)
        if not ok:
            rate_limiter.lock(f"otp_verify:user:{uid}", 900)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code.",
        )

    rate_limiter.reset(f"otp_fail:{uid}")
    store.update(
        "ws_accounts",
        {"uid": uid},
        {"email_verified": True, "updated_at": utc_now_iso()},
    )
    return {"email_verified": True}


@router.post("/session/init")
async def api_session_init(
    request: Request,
    body: Optional[SessionInitRequest] = Body(default=None),
    user: Dict[str, Any] = Depends(get_current_user),
):
    """Initialize user session, enforce Access Gate, and synchronize Firebase claims."""
    uid = user["uid"]
    enforce_rate_limit(request, "session_init", limit=30, window_seconds=60, user_id=uid)

    email = (user.get("email") or "").strip().lower()
    provider_email_verified = bool(user.get("email_verified", False))
    phone = user.get("phone_number")

    account = store.get_one("ws_accounts", {"uid": uid})
    account = enforce_account_lifecycle(uid, account)

    if not account:
        tier = body.account_tier if body else "permanent"
        now = datetime.now(timezone.utc)
        trial_expires_at = (
            (now + timedelta(days=TRIAL_ACCOUNT_DAYS)).isoformat()
            if tier == "trial_14d"
            else None
        )
        account = store.insert(
            "ws_accounts",
            {
                "uid": uid,
                "email": email,
                "email_verified": provider_email_verified,
                "phone": phone,
                "phone_verified": bool(phone),
                "full_name": user.get("name"),
                "preferred_language": "en",
                "account_tier": tier,
                "trial_expires_at": trial_expires_at,
                "upgraded_at": None,
                "account_status": "active",
                "profile_completed": False,
                "updated_at": utc_now_iso(),
            },
        )
        store.upsert(
            "ws_safety_preferences",
            {"uid": uid, "updated_at": utc_now_iso()},
            on_conflict="uid",
        )
    else:
        status_val = account.get("account_status", "active")
        if status_val == "purged":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This account has been permanently purged.",
            )
        if status_val == "expired":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your 14-day trial account has expired and its personal data has been scrubbed.",
            )
        if status_val == "suspended":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is suspended. Administrator review is required.",
            )
        patch: Dict[str, Any] = {}
        if provider_email_verified and not account.get("email_verified"):
            patch["email_verified"] = True
        if phone and not account.get("phone_verified"):
            patch["phone"] = phone
            patch["phone_verified"] = True
        if patch:
            patch["updated_at"] = utc_now_iso()
            account = store.update("ws_accounts", {"uid": uid}, patch)[0]

    status_val = account.get("account_status", "active")

    profile_complete = _compute_profile_complete(account, uid)
    if profile_complete != account.get("profile_completed"):
        account = store.update(
            "ws_accounts",
            {"uid": uid},
            {"profile_completed": profile_complete, "updated_at": utc_now_iso()},
        )[0]

    gate_passed = (
        status_val == "active"
        and bool(account.get("email_verified"))
        and profile_complete
    )

    return {
        "uid": uid,
        "account_status": status_val,
        "account_tier": account.get("account_tier", "permanent"),
        "trial_expires_at": account.get("trial_expires_at"),
        "trial_days_remaining": _compute_trial_days_remaining(account),
        "email_verified": bool(account.get("email_verified")),
        "phone_verified": bool(account.get("phone_verified")),
        "profile_completed": profile_complete,
        "gate_passed": gate_passed,
        "account": account,
    }


@router.put("/profile")
async def api_update_profile(
    request: Request,
    body: ProfileUpdateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "profile_update", limit=20, window_seconds=60, user_id=uid)

    account = enforce_account_lifecycle(uid, store.get_one("ws_accounts", {"uid": uid}))
    if not account or account.get("account_status") in ("suspended", "purged", "expired"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account unavailable.")

    if body.emergency_contact_name and body.emergency_contact_phone:
        existing_contacts = store.select("ws_emergency_contacts", {"uid": uid})
        if not existing_contacts:
            store.insert(
                "ws_emergency_contacts",
                {
                    "uid": uid,
                    "name": body.emergency_contact_name.strip(),
                    "relationship": (body.emergency_contact_relationship or "Trusted Contact").strip(),
                    "phone": body.emergency_contact_phone.strip(),
                    "notify_sms": True,
                    "notify_email": True,
                    "verification_status": "pending",
                    "share_passport_on_sos": False,
                },
            )

    updated = store.update(
        "ws_accounts",
        {"uid": uid},
        {
            "full_name": body.full_name.strip(),
            "date_of_birth": body.date_of_birth,
            "phone": body.phone.strip(),
            "preferred_language": body.preferred_language.strip(),
            "photo_url": body.photo_url,
            "blood_group": body.blood_group,
            "emergency_notes": body.emergency_notes,
            "accessibility_needs": body.accessibility_needs,
            "updated_at": utc_now_iso(),
        },
    )[0]

    profile_complete = _compute_profile_complete(updated, uid)
    updated = store.update(
        "ws_accounts",
        {"uid": uid},
        {"profile_completed": profile_complete, "updated_at": utc_now_iso()},
    )[0]
    return {"account": updated, "profile_completed": profile_complete}


@router.post("/account/upgrade")
async def api_upgrade_trial_account(
    request: Request,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "account_upgrade", limit=10, window_seconds=300, user_id=uid)
    account = enforce_account_lifecycle(uid, store.get_one("ws_accounts", {"uid": uid}))
    if not account:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account initialization required.",
        )
    status_val = account.get("account_status", "active")
    if status_val == "expired":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your 14-day trial account has expired and cannot be upgraded.",
        )
    if status_val != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only active accounts can be upgraded.",
        )
    if not account.get("email_verified"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verify your email address before upgrading to a full account.",
        )
    if account.get("account_tier") != "trial_14d":
        return {
            "account_tier": "permanent",
            "upgraded": False,
            "already_permanent": True,
            "account": account,
        }

    now_iso = utc_now_iso()
    updated = store.update(
        "ws_accounts",
        {"uid": uid},
        {
            "account_tier": "permanent",
            "trial_expires_at": None,
            "upgraded_at": now_iso,
            "updated_at": now_iso,
        },
    )[0]
    return {
        "account_tier": "permanent",
        "upgraded": True,
        "already_permanent": False,
        "account": updated,
    }


@router.post("/account/delete-request")
async def api_request_deletion(
    request: Request,
    body: DeletionConfirmRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "account_delete", limit=5, window_seconds=300, user_id=uid)
    account = enforce_account_lifecycle(uid, store.get_one("ws_accounts", {"uid": uid}))
    if not account or account.get("account_status") in ("suspended", "purged", "expired"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account unavailable.")
    if body.confirm_phrase.strip().upper() != "DELETE MY ACCOUNT":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please type 'DELETE MY ACCOUNT' to confirm.",
        )

    now = datetime.now(timezone.utc)
    scheduled = now + timedelta(days=14)
    # Revoke active location-sharing sessions immediately
    store.update(
        "ws_location_sessions",
        {"uid": uid, "is_active": True},
        {"is_active": False, "revoked_at": now.isoformat()},
    )
    updated = store.update(
        "ws_accounts",
        {"uid": uid},
        {
            "account_status": "pending_deletion",
            "deletion_requested_at": now.isoformat(),
            "deletion_scheduled_for": scheduled.isoformat(),
            "updated_at": now.isoformat(),
        },
    )
    return {
        "account_status": "pending_deletion",
        "deletion_scheduled_for": scheduled.isoformat(),
        "account": updated[0] if updated else None,
    }


@router.post("/account/recover")
async def api_recover_account(
    request: Request,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "account_recover", limit=10, window_seconds=300, user_id=uid)
    account = store.get_one("ws_accounts", {"uid": uid})
    account = enforce_account_lifecycle(uid, account)
    if not account or account.get("account_status") != "pending_deletion":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Account is not eligible for deletion recovery.",
        )
    updated = store.update(
        "ws_accounts",
        {"uid": uid},
        {
            "account_status": "active",
            "deletion_requested_at": None,
            "deletion_scheduled_for": None,
            "updated_at": utc_now_iso(),
        },
    )[0]
    return {"account_status": "active", "account": updated}


@router.get("/account/export")
async def api_export_data(
    request: Request,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "account_export", limit=5, window_seconds=300, user_id=uid)
    account = enforce_account_lifecycle(uid, store.get_one("ws_accounts", {"uid": uid}))
    if not account or account.get("account_status") in ("purged", "expired"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account unavailable.")
    return {
        "exported_at": utc_now_iso(),
        "account": account,
        "emergency_contacts": store.select("ws_emergency_contacts", {"uid": uid}),
        "safety_preferences": store.get_one("ws_safety_preferences", {"uid": uid}),
        "incidents": store.select("ws_incidents", {"uid": uid}),
        "journeys": store.select("ws_journeys", {"uid": uid}),
        "reports": store.select("ws_reports", {"uid": uid}),
    }
