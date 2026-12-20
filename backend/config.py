"""Configuration and environment validation for WomenSafe AI backend."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from typing import List

from pathlib import Path
from dotenv import load_dotenv

_ROOT_ENV = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(dotenv_path=_ROOT_ENV)
load_dotenv()


def _split_csv(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    environment: str = os.getenv("ENVIRONMENT", "development").lower()
    allowed_origins: List[str] = field(
        default_factory=lambda: _split_csv(
            os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
        )
    )
    # Separate ephemeral secrets if not configured (never shared across OTP and Admin)
    otp_hmac_secret: str = os.getenv("OTP_HMAC_SECRET") or secrets.token_hex(32)
    otp_hmac_previous_secret: str = os.getenv("OTP_HMAC_PREVIOUS_SECRET", "")
    admin_session_secret: str = os.getenv("ADMIN_SESSION_SECRET") or secrets.token_hex(32)
    admin_passkey_hash: str = os.getenv("ADMIN_PASSKEY_HASH", "").strip()
    admin_totp_secret: str = os.getenv("ADMIN_TOTP_SECRET", "").strip().replace(" ", "").upper()
    admin_totp_issuer: str = os.getenv("ADMIN_TOTP_ISSUER", "WomenSafe AI")
    admin_allowed_uids: List[str] = field(
        default_factory=lambda: _split_csv(os.getenv("ADMIN_ALLOWED_UIDS", ""))
    )

    supabase_url: str = os.getenv("SUPABASE_URL", "")
    supabase_service_role_key: str = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")

    firebase_project_id: str = os.getenv("FIREBASE_PROJECT_ID", "")
    firebase_service_account_json: str = os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON", "")

    resend_api_key: str = os.getenv("RESEND_API_KEY", "")
    resend_from_email: str = os.getenv(
        "RESEND_FROM_EMAIL", "WomenSafe AI <noreply@womensafe.example>"
    )
    smtp_host: str = os.getenv("SMTP_HOST", "")
    smtp_port: int = int(os.getenv("SMTP_PORT", "587"))
    smtp_user: str = os.getenv("SMTP_USER", "")
    smtp_password: str = os.getenv("SMTP_PASSWORD", "")

    twilio_account_sid: str = os.getenv("TWILIO_ACCOUNT_SID", "")
    twilio_auth_token: str = os.getenv("TWILIO_AUTH_TOKEN", "")
    twilio_from_number: str = os.getenv("TWILIO_FROM_NUMBER", "")

    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")

    max_payload_bytes: int = 256 * 1024  # 256 KB strict payload limit

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def supabase_configured(self) -> bool:
        return bool(self.supabase_url and self.supabase_service_role_key)

    @property
    def firebase_configured(self) -> bool:
        return bool(self.firebase_project_id or self.firebase_service_account_json)

    @property
    def admin_configured(self) -> bool:
        return bool(self.admin_passkey_hash and len(self.admin_allowed_uids) > 0)

    @property
    def sms_configured(self) -> bool:
        return bool(self.twilio_account_sid and self.twilio_auth_token and self.twilio_from_number)

    @property
    def email_configured(self) -> bool:
        return bool(self.resend_api_key or (self.smtp_host and self.smtp_user and self.smtp_password))

    @property
    def ai_configured(self) -> bool:
        return bool(self.gemini_api_key)


settings = Settings()
