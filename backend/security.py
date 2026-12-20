"""Security middleware, rate limiting, Firebase token verification, and HMAC helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, Optional, Tuple

import httpx
import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from config import settings

logger = logging.getLogger("womensafe.security")


def redact_sensitive(data: Dict[str, Any]) -> Dict[str, Any]:
    """Strip sensitive fields (coordinates, OTPs, tokens, passwords) before logging."""
    blocked = {
        "otp",
        "code",
        "password",
        "passkey",
        "token",
        "latitude",
        "longitude",
        "lat",
        "lng",
        "authorization",
        "secret",
    }
    return {
        k: ("[REDACTED]" if k.lower() in blocked else v)
        for k, v in data.items()
    }


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply strict security headers, HTTPS enforcement in prod, and payload size limits."""

    async def dispatch(self, request: Request, call_next):
        if settings.is_production:
            proto = request.headers.get("x-forwarded-proto", request.url.scheme)
            if proto != "https":
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "HTTPS is required in production."},
                )

        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.max_payload_bytes:
                    return JSONResponse(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        content={"detail": "Request payload exceeds allowed size limit."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(self), payment=()"
        )
        response.headers["Cache-Control"] = "no-store"
        return response


class SlidingWindowLimiter:
    """In-memory sliding-window rate limiter with separate emergency and brute-force buckets."""

    def __init__(self) -> None:
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lockouts: Dict[str, float] = {}

    def check(self, key: str, limit: int, window_seconds: int) -> Tuple[bool, int]:
        now = time.monotonic()
        locked_until = self._lockouts.get(key, 0.0)
        if locked_until > now:
            return False, int(locked_until - now) + 1

        bucket = self._buckets[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

        if len(bucket) >= limit:
            retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
            return False, retry_after

        bucket.append(now)
        return True, 0

    def lock(self, key: str, duration_seconds: int) -> None:
        self._lockouts[key] = time.monotonic() + duration_seconds

    def reset(self, key: str) -> None:
        self._buckets.pop(key, None)
        self._lockouts.pop(key, None)


rate_limiter = SlidingWindowLimiter()


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def enforce_rate_limit(
    request: Request,
    bucket_name: str,
    limit: int,
    window_seconds: int,
    user_id: Optional[str] = None,
) -> None:
    ip = get_client_ip(request)
    ok_ip, retry_ip = rate_limiter.check(f"{bucket_name}:ip:{ip}", limit, window_seconds)
    if not ok_ip:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many requests. Please retry in {retry_ip} seconds.",
            headers={"Retry-After": str(retry_ip)},
        )
    if user_id:
        ok_user, retry_user = rate_limiter.check(
            f"{bucket_name}:user:{user_id}", limit, window_seconds
        )
        if not ok_user:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded. Please retry in {retry_user} seconds.",
                headers={"Retry-After": str(retry_user)},
            )


# --- HMAC-SHA256 Signing & Constant-Time Verification ---

def sign_hmac_payload(payload: Dict[str, Any], secret: str) -> str:
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), encoded, hashlib.sha256).hexdigest()
    import base64
    b64 = base64.urlsafe_b64encode(encoded).decode("ascii")
    return f"{b64}.{sig}"


def verify_hmac_payload(
    token: str,
    secret: str,
    previous_secret: str = "",
) -> Optional[Dict[str, Any]]:
    import base64
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.rsplit(".", 1)
        raw = base64.urlsafe_b64decode(b64.encode("ascii"))
    except Exception:
        return None

    secrets_to_try = [secret] + ([previous_secret] if previous_secret else [])
    for sec in secrets_to_try:
        expected = hmac.new(sec.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig, expected):
            try:
                return json.loads(raw.decode("utf-8"))
            except Exception:
                return None
    return None


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_otp_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


# --- Salted Passkey Hashing (PBKDF2-HMAC-SHA256) ---

PBKDF2_DEFAULT_ITERATIONS = 600_000


def hash_admin_passkey(passkey: str, iterations: int = PBKDF2_DEFAULT_ITERATIONS) -> str:
    """Hash an admin passkey using PBKDF2-HMAC-SHA256 with a random 128-bit salt."""
    if not passkey or len(passkey) < 6:
        raise ValueError("Passkey must be at least 6 characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", passkey.encode("utf-8"), salt, iterations)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"pbkdf2_sha256${iterations}${salt_b64}${digest_b64}"


def verify_admin_passkey(passkey: str, stored_hash: str) -> bool:
    """Verify a passkey against a stored PBKDF2-HMAC-SHA256 hash in constant time."""
    if not passkey or not stored_hash:
        return False
    parts = stored_hash.strip().split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        if iterations < 100_000:
            return False
        salt = base64.urlsafe_b64decode(parts[2].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[3].encode("ascii"))
        if len(salt) < 16 or len(expected) < 32:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", passkey.encode("utf-8"), salt, iterations, dklen=len(expected)
        )
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


# --- AES-256-GCM Secret Protection & RFC 6238 TOTP ---

def _derive_aes_key(secret: str) -> bytes:
    return hashlib.sha256(b"ws-admin-totp-key:" + secret.encode("utf-8")).digest()


def encrypt_admin_secret(plaintext: str, secret: str) -> str:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_derive_aes_key(secret)).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_admin_secret(ciphertext: str, secret: str) -> Optional[str]:
    if not ciphertext:
        return None
    try:
        raw = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
        if len(raw) <= 12:
            return None
        pt = AESGCM(_derive_aes_key(secret)).decrypt(raw[:12], raw[12:], None)
        return pt.decode("utf-8")
    except Exception:
        return None


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret without padding."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode_base32_secret(secret_b32: str) -> bytes:
    cleaned = secret_b32.strip().replace(" ", "").upper()
    pad_len = (8 - len(cleaned) % 8) % 8
    raw = base64.b32decode(cleaned + ("=" * pad_len), casefold=True)
    if len(raw) < 16:
        raise ValueError("TOTP secret must be at least 128 bits.")
    return raw


def get_totp_provisioning_uri(secret_b32: str, account_name: str, issuer: str) -> str:
    key = _decode_base32_secret(secret_b32)
    return TOTP(key, 6, SHA1(), 30).get_provisioning_uri(
        account_name=account_name, issuer=issuer
    )


def verify_totp_code(
    secret_b32: str,
    code: str,
    last_used_step: int = 0,
    now_ts: Optional[int] = None,
) -> Optional[int]:
    """Verify a 6-digit TOTP code with ±1 time step skew and replay protection."""
    cleaned_code = (code or "").strip()
    if len(cleaned_code) != 6 or not cleaned_code.isdigit():
        return None
    try:
        key = _decode_base32_secret(secret_b32)
        totp = TOTP(key, 6, SHA1(), 30)
    except Exception:
        return None

    ts = int(time.time()) if now_ts is None else int(now_ts)
    current_step = ts // 30
    matched_step: Optional[int] = None
    for step in (current_step - 1, current_step, current_step + 1):
        if step <= last_used_step:
            continue
        expected = totp.generate(step * 30).decode("ascii")
        if hmac.compare_digest(cleaned_code, expected):
            matched_step = step
    return matched_step


# --- Firebase ID Token Verification (Fail Closed) ---

_firebase_app_initialized = False
_jwks_cache: Dict[str, Any] = {"keys": {}, "expires_at": 0.0}


def _init_firebase_admin() -> bool:
    global _firebase_app_initialized
    if _firebase_app_initialized:
        return True
    if not settings.firebase_service_account_json:
        return False
    try:
        import firebase_admin
        from firebase_admin import credentials

        if not firebase_admin._apps:
            raw = settings.firebase_service_account_json.strip()
            if raw.startswith("{"):
                cred = credentials.Certificate(json.loads(raw))
            else:
                cred = credentials.Certificate(raw)
            firebase_admin.initialize_app(cred)
        _firebase_app_initialized = True
        return True
    except Exception as exc:
        logger.warning("Firebase Admin init unavailable: %s", type(exc).__name__)
        return False


async def _fetch_google_public_keys() -> Dict[str, str]:
    now = time.time()
    if _jwks_cache["keys"] and _jwks_cache["expires_at"] > now:
        return _jwks_cache["keys"]
    url = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        keys = resp.json()
        _jwks_cache["keys"] = keys
        _jwks_cache["expires_at"] = now + 3600
        return keys


async def verify_firebase_id_token(token: str) -> Dict[str, Any]:
    """Verify Firebase ID token cryptographically. Never trust client-provided claims."""
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication token.",
        )

    if _init_firebase_admin():
        try:
            from firebase_admin import auth as fb_auth
            decoded = fb_auth.verify_id_token(token, check_revoked=True)
            return decoded
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authentication token.",
            )

    if not settings.firebase_project_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication service is not configured on this server.",
        )

    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        keys = await _fetch_google_public_keys()
        cert_pem = keys.get(kid)
        if not cert_pem:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token key identifier.",
            )
        from cryptography.x509 import load_pem_x509_certificate

        cert = load_pem_x509_certificate(cert_pem.encode("utf-8"))
        decoded = jwt.decode(
            token,
            key=cert.public_key(),
            algorithms=["RS256"],
            audience=settings.firebase_project_id,
            issuer=f"https://securetoken.google.com/{settings.firebase_project_id}",
        )
        if not decoded.get("sub"):
            raise ValueError("Missing subject")
        decoded["uid"] = decoded["sub"]
        return decoded
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        )


async def get_current_user(
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization Bearer token is required.",
        )
    token = authorization.split(" ", 1)[1].strip()
    return await verify_firebase_id_token(token)
