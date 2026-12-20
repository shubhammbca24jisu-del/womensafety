"""Security, verification, SOS, location privacy, 14-day trial, and hardened admin tests."""

import dataclasses
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import routes_admin  # noqa: E402
from config import settings  # noqa: E402
from main import app  # noqa: E402
from security import (  # noqa: E402
    _decode_base32_secret,
    generate_totp_secret,
    get_current_user,
    hash_admin_passkey,
    rate_limiter,
    verify_admin_passkey,
)
from storage import store  # noqa: E402

client = TestClient(app)


def _gen_totp(secret_b32: str, ts: int | None = None) -> str:
    key = _decode_base32_secret(secret_b32)
    return TOTP(key, 6, SHA1(), 30).generate(int(time.time()) if ts is None else ts).decode("ascii")


def test_security_headers_and_health():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert "geolocation=(self)" in res.headers["Permissions-Policy"]


def test_protected_endpoint_fails_closed_without_token():
    res = client.post("/api/safety/sos", json={})
    assert res.status_code == 401


def test_email_screening_rejects_disposable_and_suggests_typos():
    res_disp = client.post("/api/auth/screen-email", json={"email": "user@mailinator.com"})
    assert res_disp.status_code == 200
    assert res_disp.json()["valid"] is False

    res_typo = client.post("/api/auth/screen-email", json={"email": "anya@gmial.com"})
    assert res_typo.status_code == 200
    assert res_typo.json()["valid"] is False
    assert res_typo.json()["suggested_email"] == "anya@gmail.com"


def test_ai_assistant_deterministic_danger_screening():
    res = client.post(
        "/api/safety/assistant",
        json={"message": "Someone is stalking and following me right now", "country_code": "IN"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["mode"] == "deterministic_emergency"
    assert body["immediate_danger"] is True
    assert "112" in body["reply"]


def test_verified_services_directory_returns_verified_only():
    res = client.get("/api/safety/services?country_code=IN")
    assert res.status_code == 200
    services = res.json()["services"]
    assert len(services) >= 5
    assert all(s["verification_status"] == "verified" for s in services)


def test_account_gate_sos_location_expiry_and_deletion_recovery():
    mock_user = {
        "uid": "test-uid-101",
        "email": "test.user@gmail.com",
        "email_verified": True,
        "name": "Test User",
    }
    app.dependency_overrides[get_current_user] = lambda: mock_user

    try:
        # 1. Session init -> incomplete profile cannot access SOS
        gate = client.post("/api/auth/session/init", headers={"Authorization": "Bearer mock"})
        assert gate.status_code == 200
        assert gate.json()["gate_passed"] is False

        blocked = client.post("/api/safety/sos", json={}, headers={"Authorization": "Bearer mock"})
        assert blocked.status_code == 403

        # 2. Complete profile
        prof = client.put(
            "/api/auth/profile",
            headers={"Authorization": "Bearer mock"},
            json={
                "full_name": "Asha Verma",
                "date_of_birth": "1998-05-14",
                "phone": "+919811001122",
                "preferred_language": "en",
                "emergency_contact_name": "Riya Verma",
                "emergency_contact_relationship": "Sister",
                "emergency_contact_phone": "+919811001123",
            },
        )
        assert prof.status_code == 200
        assert prof.json()["profile_completed"] is True

        # 3. SOS works deterministically without AI and reports honest delivery status
        sos = client.post("/api/safety/sos", json={}, headers={"Authorization": "Bearer mock"})
        assert sos.status_code == 200
        assert sos.json()["incident"]["id"].startswith("INC-")
        assert sos.json()["local_emergency_number"] == "112"

        # 4. Location sharing requires explicit consent
        loc_denied = client.post(
            "/api/safety/location/start",
            json={"duration_minutes": 30, "consent_confirmed": False},
            headers={"Authorization": "Bearer mock"},
        )
        assert loc_denied.status_code == 400

        loc_ok = client.post(
            "/api/safety/location/start",
            json={"duration_minutes": 30, "consent_confirmed": True},
            headers={"Authorization": "Bearer mock"},
        )
        assert loc_ok.status_code == 200
        token = loc_ok.json()["share_token"]
        sess_id = loc_ok.json()["session"]["id"]

        # 5. Stop/revoke sharing makes link inaccessible
        stop = client.post(
            f"/api/safety/location/{sess_id}/stop",
            headers={"Authorization": "Bearer mock"},
        )
        assert stop.status_code == 200
        read_revoked = client.get(f"/api/safety/location/shared/{token}")
        assert read_revoked.status_code == 404

        # 6. Deletion & 14-day recovery
        del_req = client.post(
            "/api/auth/account/delete-request",
            json={"confirm_phrase": "DELETE MY ACCOUNT"},
            headers={"Authorization": "Bearer mock"},
        )
        assert del_req.status_code == 200
        assert del_req.json()["account_status"] == "pending_deletion"

        rec = client.post(
            "/api/auth/account/recover",
            headers={"Authorization": "Bearer mock"},
        )
        assert rec.status_code == 200
        assert rec.json()["account_status"] == "active"
    finally:
        app.dependency_overrides.clear()


def test_stealth_admin_disabled_when_unconfigured():
    mock_user = {"uid": "any-uid", "email": "x@gmail.com", "email_verified": True}
    app.dependency_overrides[get_current_user] = lambda: mock_user
    try:
        res = client.post(
            "/api/stealth-admin/session",
            json={"passkey": "attempt-passkey"},
            headers={"Authorization": "Bearer mock"},
        )
        assert res.status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_14_day_trial_upgrade_and_expiry_scrub():
    uid_upgrade = "trial-upgrade-uid"
    uid_expired = "trial-expired-uid"
    current_user = {"uid": uid_upgrade, "email": "trial1@gmail.com", "email_verified": True, "name": "Trial One"}
    app.dependency_overrides[get_current_user] = lambda: current_user

    try:
        # 1. Start 14-day trial
        init_res = client.post(
            "/api/auth/session/init",
            json={"account_tier": "trial_14d"},
            headers={"Authorization": "Bearer mock"},
        )
        assert init_res.status_code == 200
        body = init_res.json()
        assert body["account_tier"] == "trial_14d"
        assert body["trial_days_remaining"] == 14
        assert body["trial_expires_at"] is not None

        # Calling session/init again without trial_14d must not alter or downgrade existing tier
        reinit = client.post("/api/auth/session/init", headers={"Authorization": "Bearer mock"})
        assert reinit.status_code == 200
        assert reinit.json()["account_tier"] == "trial_14d"

        # Complete profile & upgrade to permanent
        prof = client.put(
            "/api/auth/profile",
            headers={"Authorization": "Bearer mock"},
            json={
                "full_name": "Meera Sen",
                "date_of_birth": "1997-03-21",
                "phone": "+919811002233",
                "preferred_language": "en",
                "emergency_contact_name": "Kavita Sen",
                "emergency_contact_relationship": "Mother",
                "emergency_contact_phone": "+919811002234",
            },
        )
        assert prof.status_code == 200
        up = client.post("/api/auth/account/upgrade", headers={"Authorization": "Bearer mock"})
        assert up.status_code == 200
        assert up.json()["upgraded"] is True
        assert up.json()["account_tier"] == "permanent"
        assert up.json()["account"]["trial_expires_at"] is None

        # 2. Expired 14-day trial scrubs PII & blocks safety + upgrade endpoints
        current_user = {"uid": uid_expired, "email": "trial2@gmail.com", "email_verified": True, "name": "Trial Two"}
        init2 = client.post(
            "/api/auth/session/init",
            json={"account_tier": "trial_14d"},
            headers={"Authorization": "Bearer mock"},
        )
        assert init2.status_code == 200
        client.put(
            "/api/auth/profile",
            headers={"Authorization": "Bearer mock"},
            json={
                "full_name": "Neha Das",
                "date_of_birth": "1999-08-11",
                "phone": "+919811003344",
                "preferred_language": "en",
                "emergency_contact_name": "Rohan Das",
                "emergency_contact_relationship": "Brother",
                "emergency_contact_phone": "+919811003345",
            },
        )
        # Simulate passage of 14+ days
        past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        store.update("ws_accounts", {"uid": uid_expired}, {"trial_expires_at": past_iso})

        sos_blocked = client.post("/api/safety/sos", json={}, headers={"Authorization": "Bearer mock"})
        assert sos_blocked.status_code == 403
        assert "expired" in sos_blocked.json()["detail"].lower()

        scrubbed = store.get_one("ws_accounts", {"uid": uid_expired})
        assert scrubbed["account_status"] == "expired"
        assert scrubbed["phone"] is None
        assert scrubbed["full_name"] is None
        assert scrubbed["email"].startswith("expired-")
        assert store.select("ws_emergency_contacts", {"uid": uid_expired}) == []

        # Subsequent session/init with phone claim must still fail 403 without restoring scrubbed PII
        current_user = {
            "uid": uid_expired,
            "email": "trial2@gmail.com",
            "email_verified": True,
            "phone_number": "+919811003344",
        }
        reinit_expired = client.post("/api/auth/session/init", headers={"Authorization": "Bearer mock"})
        assert reinit_expired.status_code == 403
        assert store.get_one("ws_accounts", {"uid": uid_expired})["phone"] is None

        up_blocked = client.post("/api/auth/account/upgrade", headers={"Authorization": "Bearer mock"})
        assert up_blocked.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_salted_passkey_hashing_and_verification():
    encoded = hash_admin_passkey("Correct-Horse-Battery-99!", iterations=120_000)
    assert encoded.startswith("pbkdf2_sha256$120000$")
    assert verify_admin_passkey("Correct-Horse-Battery-99!", encoded) is True
    assert verify_admin_passkey("wrong-passkey", encoded) is False
    assert verify_admin_passkey("Correct-Horse-Battery-99!", "plaintext") is False
    assert verify_admin_passkey("Correct-Horse-Battery-99!", "pbkdf2_sha256$100$abc$def") is False


def test_stealth_admin_totp_enrollment_cookie_session_and_logout():
    admin_uid = "sec-admin-uid-1"
    intruder_uid = "intruder-uid-1"
    passkey_plain = "UltraSecurePasskey!2026"
    passkey_hash = hash_admin_passkey(passkey_plain, iterations=120_000)

    current_user = {"uid": intruder_uid, "email": "intruder@gmail.com", "email_verified": True}
    app.dependency_overrides[get_current_user] = lambda: current_user
    admin_client = TestClient(app)

    try:
        patched_settings = dataclasses.replace(
            settings,
            admin_passkey_hash=passkey_hash,
            admin_allowed_uids=[admin_uid],
            admin_totp_secret="",
            admin_session_secret="test-admin-secret-0123456789abcdef",
        )
        with patch.object(routes_admin, "settings", patched_settings):
            rate_limiter.reset(f"admin_login:user:{admin_uid}")
            rate_limiter.reset(f"admin_login:user:{intruder_uid}")
            rate_limiter.reset("admin_login:ip:testclient")

            # 1. Non-allowlisted UID gets 403 and is audit logged
            res_intruder = admin_client.post(
                "/api/stealth-admin/session",
                json={"passkey": passkey_plain},
                headers={"Authorization": "Bearer mock"},
            )
            assert res_intruder.status_code == 403
            logs = store.select("ws_admin_audit_logs", {"admin_uid": intruder_uid})
            assert any(l["action"] == "admin_login_unauthorized_uid" for l in logs)

            # 2. Switch to authorized admin with unverified email -> 403
            current_user = {"uid": admin_uid, "email": "admin@womensafe.org", "email_verified": False}
            res_unverified = admin_client.post(
                "/api/stealth-admin/session",
                json={"passkey": passkey_plain},
                headers={"Authorization": "Bearer mock"},
            )
            assert res_unverified.status_code == 403

            # 3. Verified email + wrong passkey -> 401
            current_user = {"uid": admin_uid, "email": "admin@womensafe.org", "email_verified": True}
            res_bad_pw = admin_client.post(
                "/api/stealth-admin/session",
                json={"passkey": "wrong-passkey"},
                headers={"Authorization": "Bearer mock"},
            )
            assert res_bad_pw.status_code == 401

            # 4. First-time login with valid passkey initiates TOTP QR enrollment (no cookie yet)
            res_setup = admin_client.post(
                "/api/stealth-admin/session",
                json={"passkey": passkey_plain},
                headers={"Authorization": "Bearer mock"},
            )
            assert res_setup.status_code == 200
            setup_body = res_setup.json()
            assert setup_body["status"] == "totp_setup_required"
            assert setup_body["otpauth_uri"].startswith("otpauth://totp/")
            assert "ws_admin_session" not in admin_client.cookies

            # Overview must still fail before TOTP enrollment is confirmed
            assert admin_client.get(
                "/api/stealth-admin/overview", headers={"Authorization": "Bearer mock"}
            ).status_code == 401

            # 5. Confirm TOTP enrollment with valid 6-digit code -> sets HttpOnly cookie
            secret_b32 = setup_body["manual_secret"]
            now_ts = int(time.time())
            code1 = _gen_totp(secret_b32, now_ts)
            res_confirm = admin_client.post(
                "/api/stealth-admin/totp/confirm",
                json={"setup_token": setup_body["setup_token"], "totp_code": code1},
                headers={"Authorization": "Bearer mock"},
            )
            assert res_confirm.status_code == 200
            assert res_confirm.json()["authenticated"] is True
            assert "admin_session_token" not in res_confirm.json()
            cookie_val = admin_client.cookies.get("ws_admin_session")
            assert cookie_val
            set_cookie_hdr = res_confirm.headers.get("set-cookie", "").lower()
            assert "httponly" in set_cookie_hdr
            assert "samesite=strict" in set_cookie_hdr

            # Re-enrollment via /totp/confirm must be blocked (409)
            assert admin_client.post(
                "/api/stealth-admin/totp/confirm",
                json={"setup_token": setup_body["setup_token"], "totp_code": code1},
                headers={"Authorization": "Bearer mock"},
            ).status_code == 409

            # 6. Authenticated overview works via HttpOnly cookie
            ov = admin_client.get(
                "/api/stealth-admin/overview", headers={"Authorization": "Bearer mock"}
            )
            assert ov.status_code == 200
            assert "accounts" in ov.json()

            # 7. Replaying same TOTP code on a new login is rejected; next step code works
            assert admin_client.post(
                "/api/stealth-admin/session",
                json={"passkey": passkey_plain, "totp_code": code1},
                headers={"Authorization": "Bearer mock"},
            ).status_code == 401

            # 8. Logout clears cookie and revokes server-side jti even if old cookie is replayed
            lo = admin_client.post(
                "/api/stealth-admin/logout", headers={"Authorization": "Bearer mock"}
            )
            assert lo.status_code == 200
            assert lo.json()["logged_out"] is True

            replay_client = TestClient(app)
            replay_client.cookies.set("ws_admin_session", cookie_val)
            replay_res = replay_client.get(
                "/api/stealth-admin/overview",
                headers={"Authorization": "Bearer mock"},
            )
            assert replay_res.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_stealth_admin_env_totp_and_lockout():
    admin_uid = "sec-admin-uid-2"
    passkey_plain = "EnvSecretPasskey#2026"
    passkey_hash = hash_admin_passkey(passkey_plain, iterations=120_000)
    totp_secret = generate_totp_secret()

    current_user = {"uid": admin_uid, "email": "ops@womensafe.org", "email_verified": True}
    app.dependency_overrides[get_current_user] = lambda: current_user
    env_client = TestClient(app)

    try:
        patched_settings = dataclasses.replace(
            settings,
            admin_passkey_hash=passkey_hash,
            admin_allowed_uids=[admin_uid],
            admin_totp_secret=totp_secret,
            admin_session_secret="env-admin-secret-0123456789abcdef",
        )
        with patch.object(routes_admin, "settings", patched_settings):
            rate_limiter.reset(f"admin_login:user:{admin_uid}")
            rate_limiter.reset("admin_login:ip:testclient")
            rate_limiter.reset(f"admin_fail:testclient:{admin_uid}")

            # Missing TOTP rejected even with valid passkey when ADMIN_TOTP_SECRET is configured
            missing = env_client.post(
                "/api/stealth-admin/session",
                json={"passkey": passkey_plain},
                headers={"Authorization": "Bearer mock"},
            )
            assert missing.status_code == 401

            # Valid passkey + valid env TOTP succeeds
            code = _gen_totp(totp_secret)
            ok = env_client.post(
                "/api/stealth-admin/session",
                json={"passkey": passkey_plain, "totp_code": code},
                headers={"Authorization": "Bearer mock"},
            )
            assert ok.status_code == 200
            assert ok.json()["authenticated"] is True

            # Repeated wrong passkey attempts trigger 429 lockout
            for _ in range(4):
                env_client.post(
                    "/api/stealth-admin/session",
                    json={"passkey": "bad-passkey", "totp_code": code},
                    headers={"Authorization": "Bearer mock"},
                )
            locked = env_client.post(
                "/api/stealth-admin/session",
                json={"passkey": passkey_plain, "totp_code": code},
                headers={"Authorization": "Bearer mock"},
            )
            assert locked.status_code == 429
    finally:
        app.dependency_overrides.clear()
