"""Core safety routes: SOS, Live Location Sharing, Safe Journey, Contacts, AI Assistant, Services."""

from __future__ import annotations

import logging
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from config import settings
from routes_auth import enforce_account_lifecycle
from security import enforce_rate_limit, get_current_user, hash_token
from storage import store, utc_now_iso

logger = logging.getLogger("womensafe.safety")
router = APIRouter(prefix="/api/safety", tags=["safety"])

IMMEDIATE_DANGER_PATTERNS = re.compile(
    r"\b(help me|sos|attack|attacking|assault|stalking|stalker|following me|followed|"
    r"threat|threatening|violence|violent|hit me|hurt me|weapon|knife|gun|kidnap|"
    r"trapped|unsafe right now|emergency|bleeding|abuse|abusing)\b",
    re.IGNORECASE,
)


def _require_verified_active_account(uid: str) -> Dict[str, Any]:
    account = enforce_account_lifecycle(uid, store.get_one("ws_accounts", {"uid": uid}))
    if not account:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account initialization required.",
        )
    if account.get("account_status") == "expired":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your 14-day trial account has expired and its personal data has been scrubbed.",
        )
    if account.get("account_status") != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is not active.",
        )
    if not account.get("email_verified") or not account.get("profile_completed"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Complete email verification and safety profile before accessing this feature.",
        )
    return account


# --- Models ---

class ContactCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    relationship: str = Field(..., min_length=1, max_length=60)
    phone: str = Field(..., min_length=13, max_length=13, pattern=r"^\+91\d{10}$")
    email: Optional[str] = Field(default=None, max_length=254)
    notify_sms: bool = True
    notify_email: bool = True
    share_passport_on_sos: bool = False


class SosTriggerRequest(BaseModel):
    latitude: Optional[float] = Field(default=None, ge=-90, le=90)
    longitude: Optional[float] = Field(default=None, ge=-180, le=180)
    accuracy_meters: Optional[float] = Field(default=None, ge=0, le=50000)
    notes: Optional[str] = Field(default=None, max_length=400)
    share_location: bool = False


class LocationStartRequest(BaseModel):
    duration_minutes: int = Field(default=60, ge=5, le=480)
    authorized_contact_ids: List[str] = Field(default_factory=list)
    consent_confirmed: bool = False


class LocationUpdateRequest(BaseModel):
    latitude: float = Field(..., ge=-90, le=90)
    longitude: float = Field(..., ge=-180, le=180)
    accuracy_meters: Optional[float] = Field(default=None, ge=0, le=50000)


class JourneyCreateRequest(BaseModel):
    origin: str = Field(..., min_length=2, max_length=160)
    destination: str = Field(..., min_length=2, max_length=160)
    expected_arrival_minutes: int = Field(default=45, ge=5, le=720)
    check_in_interval_minutes: int = Field(default=15, ge=5, le=120)
    contact_ids: List[str] = Field(default_factory=list)
    escalation_policy: str = Field(
        default="notify_selected_contacts",
        pattern=r"^(remind_only|notify_selected_contacts)$",
    )


class ReportCreateRequest(BaseModel):
    report_type: str = Field(..., min_length=2, max_length=60)
    area_label: str = Field(..., min_length=2, max_length=120)
    description: str = Field(..., min_length=10, max_length=1000)


class AssistantQueryRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=1500)
    country_code: str = Field(default="IN", min_length=2, max_length=4)


# --- Trusted Contacts ---

@router.get("/contacts")
async def list_contacts(request: Request, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["uid"]
    enforce_rate_limit(request, "contacts_read", limit=60, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    return {"contacts": store.select("ws_emergency_contacts", {"uid": uid})}


@router.post("/contacts")
async def create_contact(
    request: Request,
    body: ContactCreate,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "contacts_write", limit=20, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    contact = store.insert(
        "ws_emergency_contacts",
        {
            "uid": uid,
            "name": body.name.strip(),
            "relationship": body.relationship.strip(),
            "phone": body.phone.strip(),
            "email": body.email.strip().lower() if body.email else None,
            "notify_sms": body.notify_sms,
            "notify_email": body.notify_email,
            "share_passport_on_sos": body.share_passport_on_sos,
            "verification_status": "pending",
        },
    )
    return {"contact": contact}


@router.delete("/contacts/{contact_id}")
async def delete_contact(
    request: Request,
    contact_id: str,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "contacts_write", limit=20, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    removed = store.delete("ws_emergency_contacts", {"id": contact_id, "uid": uid})
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Contact not found.")
    return {"revoked": True}


# --- Deterministic SOS Emergency System ---

async def _send_sms_real(to_phone: str, message: str) -> str:
    if not settings.sms_configured:
        return "pending_provider_unconfigured"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            url = f"https://api.twilio.com/2010-04-01/Accounts/{settings.twilio_account_sid}/Messages.json"
            resp = await client.post(
                url,
                auth=(settings.twilio_account_sid, settings.twilio_auth_token),
                data={"From": settings.twilio_from_number, "To": to_phone, "Body": message},
            )
            return "sent" if resp.status_code < 300 else "failed"
    except Exception:
        return "failed"


async def _send_email_real(to_email: str, subject: str, body: str) -> str:
    if not settings.resend_api_key:
        return "pending_provider_unconfigured"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {settings.resend_api_key}"},
                json={
                    "from": settings.resend_from_email,
                    "to": [to_email],
                    "subject": subject,
                    "text": body,
                },
            )
            return "sent" if resp.status_code < 300 else "failed"
    except Exception:
        return "failed"


@router.post("/sos")
async def trigger_sos(
    request: Request,
    body: SosTriggerRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    # Dedicated emergency policy: allows rapid legitimate emergency retries while preventing flood
    enforce_rate_limit(request, "sos_trigger", limit=6, window_seconds=60, user_id=uid)
    account = _require_verified_active_account(uid)

    # Deduplicate accidental double-triggers within 10 seconds
    recent = store.select("ws_incidents", {"uid": uid}, order_desc="created_at", limit=1)
    if recent:
        last = recent[0]
        if last.get("status") in ("created", "processing", "notification_pending", "notification_sent"):
            try:
                created_dt = datetime.fromisoformat(last["created_at"].replace("Z", "+00:00"))
                if (datetime.now(timezone.utc) - created_dt).total_seconds() < 10:
                    return {"incident": last, "deduplicated": True}
            except Exception:
                pass

    incident_id = f"INC-{secrets.token_hex(4).upper()}"
    contacts = store.select("ws_emergency_contacts", {"uid": uid})
    active_contacts = [c for c in contacts if c.get("verification_status") != "revoked"]

    session_id = None
    share_token = None
    if body.share_location and body.latitude is not None and body.longitude is not None:
        share_token = secrets.token_urlsafe(32)
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        session = store.insert(
            "ws_location_sessions",
            {
                "uid": uid,
                "share_token_hash": hash_token(share_token),
                "authorized_contact_ids": [c["id"] for c in active_contacts],
                "is_active": True,
                "expires_at": expires_at,
            },
        )
        session_id = session["id"]
        store.insert(
            "ws_location_updates",
            {
                "session_id": session_id,
                "uid": uid,
                "latitude": body.latitude,
                "longitude": body.longitude,
                "accuracy_meters": body.accuracy_meters,
                "recorded_at": utc_now_iso(),
            },
        )

    delivery_results: List[Dict[str, Any]] = []
    sender_name = account.get("full_name") or "A WomenSafe AI user"
    alert_text = f"EMERGENCY SOS from {sender_name}. Incident ID: {incident_id}."
    if share_token:
        alert_text += " Explicit live-location session started (expires in 2h)."

    for contact in active_contacts:
        if contact.get("notify_sms") and contact.get("phone"):
            sms_status = await _send_sms_real(contact["phone"], alert_text)
            delivery_results.append(
                {"contact_id": contact["id"], "contact_name": contact["name"], "channel": "sms", "status": sms_status}
            )
        if contact.get("notify_email") and contact.get("email"):
            email_status = await _send_email_real(
                contact["email"], f"URGENT SOS Alert ({incident_id})", alert_text
            )
            delivery_results.append(
                {"contact_id": contact["id"], "contact_name": contact["name"], "channel": "email", "status": email_status}
            )

    statuses = {r["status"] for r in delivery_results}
    if not delivery_results:
        overall = "failed"
    elif statuses == {"sent"}:
        overall = "notification_sent"
    elif "sent" in statuses:
        overall = "partially_delivered"
    elif "pending_provider_unconfigured" in statuses:
        overall = "notification_pending"
    else:
        overall = "failed"

    incident = store.insert(
        "ws_incidents",
        {
            "id": incident_id,
            "uid": uid,
            "incident_type": "sos",
            "status": overall,
            "latitude": body.latitude if body.share_location else None,
            "longitude": body.longitude if body.share_location else None,
            "accuracy_meters": body.accuracy_meters if body.share_location else None,
            "location_session_id": session_id,
            "delivery_results": delivery_results,
            "notes": body.notes,
            "updated_at": utc_now_iso(),
        },
    )
    return {
        "incident": incident,
        "local_emergency_number": "112",
        "share_token": share_token,
        "deduplicated": False,
    }


@router.post("/sos/{incident_id}/status")
async def update_sos_status(
    request: Request,
    incident_id: str,
    new_status: str,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "sos_update", limit=20, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    if new_status not in ("resolved", "cancelled"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid status transition.")
    updated = store.update(
        "ws_incidents",
        {"id": incident_id, "uid": uid},
        {"status": new_status, "updated_at": utc_now_iso()},
    )
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    return {"incident": updated[0]}


@router.get("/incidents")
async def list_incidents(request: Request, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["uid"]
    enforce_rate_limit(request, "incidents_read", limit=60, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    return {"incidents": store.select("ws_incidents", {"uid": uid}, order_desc="created_at")}


# --- Live Location Sharing (Privacy-First) ---

@router.post("/location/start")
async def start_location_session(
    request: Request,
    body: LocationStartRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "loc_start", limit=15, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    if not body.consent_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit user consent is required to start location sharing.",
        )

    raw_token = secrets.token_urlsafe(32)
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=body.duration_minutes)).isoformat()
    session = store.insert(
        "ws_location_sessions",
        {
            "uid": uid,
            "share_token_hash": hash_token(raw_token),
            "authorized_contact_ids": body.authorized_contact_ids,
            "is_active": True,
            "expires_at": expires_at,
        },
    )
    return {"session": session, "share_token": raw_token}


@router.post("/location/{session_id}/update")
async def push_location_update(
    request: Request,
    session_id: str,
    body: LocationUpdateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "loc_update", limit=60, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    session = store.get_one("ws_location_sessions", {"id": session_id, "uid": uid})
    if not session or not session.get("is_active") or session.get("revoked_at"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Location session is inactive or revoked.")

    if datetime.now(timezone.utc) >= datetime.fromisoformat(session["expires_at"].replace("Z", "+00:00")):
        store.update("ws_location_sessions", {"id": session_id}, {"is_active": False})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Location session has expired.")

    upd = store.insert(
        "ws_location_updates",
        {
            "session_id": session_id,
            "uid": uid,
            "latitude": body.latitude,
            "longitude": body.longitude,
            "accuracy_meters": body.accuracy_meters,
            "recorded_at": utc_now_iso(),
        },
    )
    return {"recorded_at": upd["recorded_at"]}


@router.post("/location/{session_id}/stop")
async def stop_location_session(
    request: Request,
    session_id: str,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "loc_stop", limit=20, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    updated = store.update(
        "ws_location_sessions",
        {"id": session_id, "uid": uid},
        {"is_active": False, "revoked_at": utc_now_iso()},
    )
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")
    return {"revoked": True, "session": updated[0]}


@router.get("/location/shared/{share_token}")
async def read_shared_location(request: Request, share_token: str):
    """Authorized read via unguessable token; fails closed when expired or revoked."""
    enforce_rate_limit(request, "loc_shared_read", limit=30, window_seconds=60)
    session = store.get_one("ws_location_sessions", {"share_token_hash": hash_token(share_token)})
    if not session or not session.get("is_active") or session.get("revoked_at"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sharing session is unavailable or revoked.")

    if datetime.now(timezone.utc) >= datetime.fromisoformat(session["expires_at"].replace("Z", "+00:00")):
        store.update("ws_location_sessions", {"id": session["id"]}, {"is_active": False})
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Sharing session has expired.")

    updates = store.select(
        "ws_location_updates",
        {"session_id": session["id"]},
        order_desc="recorded_at",
        limit=1,
    )
    latest = updates[0] if updates else None
    return {
        "session_id": session["id"],
        "expires_at": session["expires_at"],
        "last_location": (
            {
                "latitude": latest["latitude"],
                "longitude": latest["longitude"],
                "accuracy_meters": latest.get("accuracy_meters"),
                "recorded_at": latest["recorded_at"],
            }
            if latest
            else None
        ),
    }


# --- Safe Journey ---

@router.get("/journeys")
async def list_journeys(request: Request, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["uid"]
    enforce_rate_limit(request, "journey_read", limit=60, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    return {"journeys": store.select("ws_journeys", {"uid": uid}, order_desc="created_at")}


@router.post("/journeys")
async def create_journey(
    request: Request,
    body: JourneyCreateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "journey_write", limit=20, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    now = datetime.now(timezone.utc)
    journey = store.insert(
        "ws_journeys",
        {
            "uid": uid,
            "origin": body.origin.strip(),
            "destination": body.destination.strip(),
            "expected_arrival_at": (now + timedelta(minutes=body.expected_arrival_minutes)).isoformat(),
            "check_in_interval_minutes": body.check_in_interval_minutes,
            "next_check_in_at": (now + timedelta(minutes=body.check_in_interval_minutes)).isoformat(),
            "contact_ids": body.contact_ids,
            "escalation_policy": body.escalation_policy,
            "status": "active",
            "escalation_delivery": [],
            "updated_at": now.isoformat(),
        },
    )
    return {"journey": journey}


@router.post("/journeys/{journey_id}/check-in")
async def journey_check_in(
    request: Request,
    journey_id: str,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "journey_write", limit=30, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    journey = store.get_one("ws_journeys", {"id": journey_id, "uid": uid})
    if not journey:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Journey not found.")
    now = datetime.now(timezone.utc)
    next_ci = (now + timedelta(minutes=journey["check_in_interval_minutes"])).isoformat()
    updated = store.update(
        "ws_journeys",
        {"id": journey_id, "uid": uid},
        {"status": "active", "next_check_in_at": next_ci, "grace_until": None, "updated_at": now.isoformat()},
    )[0]
    return {"journey": updated}


@router.post("/journeys/{journey_id}/complete")
async def complete_journey(
    request: Request,
    journey_id: str,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "journey_write", limit=20, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    updated = store.update(
        "ws_journeys",
        {"id": journey_id, "uid": uid},
        {"status": "completed", "updated_at": utc_now_iso()},
    )
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Journey not found.")
    return {"journey": updated[0]}


# --- AI Safety Assistant (Deterministic Screening First + Graceful Fallback) ---

@router.post("/assistant")
async def ai_safety_assistant(request: Request, body: AssistantQueryRequest):
    """Public/demo-compatible assistant endpoint with deterministic danger screening first."""
    enforce_rate_limit(request, "assistant", limit=25, window_seconds=60)
    emergency_number = "112" if body.country_code.upper() == "IN" else "local emergency services"

    # 1. Deterministic safety screening BEFORE any AI request
    if IMMEDIATE_DANGER_PATTERNS.search(body.message):
        return {
            "mode": "deterministic_emergency",
            "immediate_danger": True,
            "recommended_actions": [
                {"type": "sos", "label": "Activate SOS Alert"},
                {"type": "call", "label": f"Call {emergency_number}", "number": emergency_number},
                {"type": "contact", "label": "Notify a Trusted Contact"},
            ],
            "reply": (
                f"**Your immediate safety comes first.**\n\n"
                f"1. If you are in immediate danger, **call {emergency_number}** right now or use the **SOS button** to alert your trusted contacts.\n"
                f"2. Move toward a well-lit, populated area or a trusted nearby location if it is safe to do so.\n"
                f"3. You do not need to explain everything right now — focus on reaching safety."
            ),
        }

    # 2. Optional AI layer when GEMINI_API_KEY is configured
    if settings.ai_configured:
        system_prompt = (
            "You are WomenSafe AI, a calm, empowering, privacy-first personal safety companion. "
            "Never guarantee physical safety, never claim to contact police, never blame victims, "
            "never encourage confrontation, and never invent legal advice or helpline numbers. "
            f"For India, the verified emergency number is 112 and Women Helpline is 181."
        )
        try:
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{settings.gemini_model}:generateContent?key={settings.gemini_api_key}"
            )
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(
                    url,
                    json={
                        "system_instruction": {"parts": [{"text": system_prompt}]},
                        "contents": [{"role": "user", "parts": [{"text": body.message}]}],
                    },
                )
                if resp.status_code < 300:
                    data = resp.json()
                    text = (
                        data.get("candidates", [{}])[0]
                        .get("content", {})
                        .get("parts", [{}])[0]
                        .get("text")
                    )
                    if text:
                        return {
                            "mode": "ai",
                            "immediate_danger": False,
                            "recommended_actions": [],
                            "reply": text,
                        }
        except Exception as exc:
            logger.warning("AI assistant fallback triggered: %s", type(exc).__name__)

    # 3. Deterministic fallback when AI is unavailable
    return {
        "mode": "deterministic_fallback",
        "immediate_danger": False,
        "recommended_actions": [
            {"type": "journey", "label": "Start Safe Journey"},
            {"type": "services", "label": "View Verified Support Services"},
        ],
        "reply": (
            "Here is practical safety guidance (AI cloud service is currently in offline/demo mode):\n\n"
            "- **Plan a Safe Journey:** Set your destination and check-in interval before travelling.\n"
            "- **Keep Trusted Contacts Ready:** Verify at least one trusted contact so SOS alerts reach them.\n"
            f"- **Verified Emergency Numbers:** Call **{emergency_number}** for immediate police/emergency response, or **181** for the Women Helpline in India."
        ),
    }


# --- Reports & Verified Support Services ---

@router.post("/reports")
async def create_report(
    request: Request,
    body: ReportCreateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
):
    uid = user["uid"]
    enforce_rate_limit(request, "report_write", limit=10, window_seconds=300, user_id=uid)
    _require_verified_active_account(uid)
    report = store.insert(
        "ws_reports",
        {
            "id": f"REP-{secrets.token_hex(3).upper()}",
            "uid": uid,
            "report_type": body.report_type.strip(),
            "area_label": body.area_label.strip(),
            "description": body.description.strip(),
            "status": "submitted",
        },
    )
    return {"report": report}


@router.get("/reports")
async def list_reports(request: Request, user: Dict[str, Any] = Depends(get_current_user)):
    uid = user["uid"]
    enforce_rate_limit(request, "report_read", limit=60, window_seconds=60, user_id=uid)
    _require_verified_active_account(uid)
    return {"reports": store.select("ws_reports", {"uid": uid}, order_desc="created_at")}


@router.get("/services")
async def list_verified_services(request: Request, country_code: str = "IN"):
    """Public read-only directory of verified support organizations."""
    enforce_rate_limit(request, "services_read", limit=60, window_seconds=60)
    services = store.select(
        "ws_support_services",
        {"verification_status": "verified", "country_code": country_code.upper()},
    )
    return {"services": services}
