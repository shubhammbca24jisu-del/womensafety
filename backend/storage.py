"""Database abstraction for WomenSafe AI: Supabase (service_role) with in-memory fallback."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from config import settings


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


VERIFIED_SUPPORT_SERVICES: List[Dict[str, Any]] = [
    {
        "id": "svc-in-112",
        "name": "Emergency Response Support System (ERSS)",
        "category": "Police & Emergency",
        "location": "Pan-India",
        "country_code": "IN",
        "phone": "112",
        "email": None,
        "official_website": "https://112.gov.in",
        "verification_status": "verified",
        "verified_by": "Public Government Registry",
        "last_verified_at": "2026-12-01T00:00:00Z",
    },
    {
        "id": "svc-in-181",
        "name": "Women Helpline (All India)",
        "category": "Women's Helpline",
        "location": "Pan-India",
        "country_code": "IN",
        "phone": "181",
        "email": None,
        "official_website": "https://wcd.nic.in",
        "verification_status": "verified",
        "verified_by": "Ministry of Women & Child Development",
        "last_verified_at": "2026-12-01T00:00:00Z",
    },
    {
        "id": "svc-in-ncw",
        "name": "National Commission for Women (NCW) 24x7 Helpline",
        "category": "Government Support",
        "location": "New Delhi / Pan-India",
        "country_code": "IN",
        "phone": "7827170170",
        "email": "complaintcell-ncw@nic.in",
        "official_website": "https://www.ncw.gov.in",
        "verification_status": "verified",
        "verified_by": "Official NCW Directory",
        "last_verified_at": "2026-12-01T00:00:00Z",
    },
    {
        "id": "svc-in-1930",
        "name": "National Cyber Crime Helpline",
        "category": "Cyber Safety & Legal",
        "location": "Pan-India",
        "country_code": "IN",
        "phone": "1930",
        "email": None,
        "official_website": "https://cybercrime.gov.in",
        "verification_status": "verified",
        "verified_by": "Ministry of Home Affairs",
        "last_verified_at": "2026-12-01T00:00:00Z",
    },
    {
        "id": "svc-in-nalsa",
        "name": "National Legal Services Authority (NALSA)",
        "category": "Legal Assistance",
        "location": "Pan-India",
        "country_code": "IN",
        "phone": "15100",
        "email": "nalsa-dla@nic.in",
        "official_website": "https://nalsa.gov.in",
        "verification_status": "verified",
        "verified_by": "NALSA Official Registry",
        "last_verified_at": "2026-12-01T00:00:00Z",
    },
    {
        "id": "svc-in-icall",
        "name": "iCall Psychosocial Helpline (TISS)",
        "category": "Counselling & Crisis Support",
        "location": "Mumbai / Pan-India",
        "country_code": "IN",
        "phone": "9152987821",
        "email": "icall@tiss.edu",
        "official_website": "https://icallhelpline.org",
        "verification_status": "verified",
        "verified_by": "TISS Public Directory",
        "last_verified_at": "2026-12-01T00:00:00Z",
    },
]


class DataStore:
    """Unified store that uses Supabase service_role when configured, or in-memory tables."""

    def __init__(self) -> None:
        self._client = None
        if settings.supabase_configured:
            try:
                from supabase import create_client
                self._client = create_client(
                    settings.supabase_url, settings.supabase_service_role_key
                )
            except Exception:
                self._client = None

        self._mem: Dict[str, List[Dict[str, Any]]] = {
            "ws_accounts": [],
            "ws_emergency_contacts": [],
            "ws_safety_preferences": [],
            "ws_incidents": [],
            "ws_location_sessions": [],
            "ws_location_updates": [],
            "ws_journeys": [],
            "ws_reports": [],
            "ws_support_services": [dict(item) for item in VERIFIED_SUPPORT_SERVICES],
            "ws_admin_audit_logs": [],
            "ws_admin_credentials": [],
            "ws_admin_sessions": [],
        }

    @property
    def is_supabase(self) -> bool:
        return self._client is not None

    def select(
        self,
        table: str,
        filters: Optional[Dict[str, Any]] = None,
        order_desc: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        filters = filters or {}
        if self._client is not None:
            q = self._client.table(table).select("*")
            for k, v in filters.items():
                q = q.eq(k, v)
            if order_desc:
                q = q.order(order_desc, desc=True)
            if limit:
                q = q.limit(limit)
            return q.execute().data or []

        rows = [
            dict(r)
            for r in self._mem[table]
            if all(r.get(k) == v for k, v in filters.items())
        ]
        if order_desc:
            rows.sort(key=lambda r: r.get(order_desc) or "", reverse=True)
        if limit:
            rows = rows[:limit]
        return rows

    def get_one(self, table: str, filters: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        rows = self.select(table, filters=filters, limit=1)
        return rows[0] if rows else None

    def insert(self, table: str, record: Dict[str, Any]) -> Dict[str, Any]:
        payload = dict(record)
        no_uuid_tables = ("ws_accounts", "ws_safety_preferences", "ws_admin_credentials", "ws_admin_sessions")
        no_created_tables = ("ws_safety_preferences", "ws_admin_credentials")
        if "id" not in payload and table not in no_uuid_tables:
            payload["id"] = str(uuid.uuid4())
        if "created_at" not in payload and table not in no_created_tables:
            payload["created_at"] = utc_now_iso()

        if self._client is not None:
            res = self._client.table(table).insert(payload).execute()
            return res.data[0] if res.data else payload

        self._mem[table].append(payload)
        return dict(payload)

    def upsert(self, table: str, record: Dict[str, Any], on_conflict: str) -> Dict[str, Any]:
        payload = dict(record)
        if self._client is not None:
            res = self._client.table(table).upsert(payload, on_conflict=on_conflict).execute()
            return res.data[0] if res.data else payload

        key_val = payload.get(on_conflict)
        for idx, row in enumerate(self._mem[table]):
            if row.get(on_conflict) == key_val:
                updated = {**row, **payload}
                self._mem[table][idx] = updated
                return dict(updated)
        return self.insert(table, payload)

    def update(
        self, table: str, filters: Dict[str, Any], patch: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        if self._client is not None:
            q = self._client.table(table).update(patch)
            for k, v in filters.items():
                q = q.eq(k, v)
            res = q.execute()
            return res.data or []

        updated_rows = []
        for idx, row in enumerate(self._mem[table]):
            if all(row.get(k) == v for k, v in filters.items()):
                new_row = {**row, **patch}
                self._mem[table][idx] = new_row
                updated_rows.append(dict(new_row))
        return updated_rows

    def delete(self, table: str, filters: Dict[str, Any]) -> int:
        if self._client is not None:
            q = self._client.table(table).delete()
            for k, v in filters.items():
                q = q.eq(k, v)
            res = q.execute()
            return len(res.data or [])

        before = len(self._mem[table])
        self._mem[table] = [
            r
            for r in self._mem[table]
            if not all(r.get(k) == v for k, v in filters.items())
        ]
        return before - len(self._mem[table])


store = DataStore()
