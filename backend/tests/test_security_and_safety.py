"""Security, verification, SOS, location privacy, and AI screening tests."""

import os
import sys
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from main import app  # noqa: E402
from security import get_current_user  # noqa: E402

client = TestClient(app)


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
