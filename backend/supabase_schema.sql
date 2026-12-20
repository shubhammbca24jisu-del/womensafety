-- WomenSafe AI — Supabase PostgreSQL Schema & Row Level Security (RLS)
-- All tables are prefixed with ws_ and enforce strict RLS.
-- Backend uses service_role key; direct public/anon access is denied.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Accounts & Lifecycle
CREATE TABLE IF NOT EXISTS ws_accounts (
    uid TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    phone TEXT,
    phone_verified BOOLEAN NOT NULL DEFAULT FALSE,
    full_name TEXT,
    date_of_birth DATE,
    preferred_language TEXT NOT NULL DEFAULT 'en',
    photo_url TEXT,
    blood_group TEXT,
    emergency_notes TEXT,
    accessibility_needs TEXT,
    account_tier TEXT NOT NULL DEFAULT 'permanent'
        CHECK (account_tier IN ('permanent', 'trial_14d')),
    trial_expires_at TIMESTAMPTZ,
    upgraded_at TIMESTAMPTZ,
    account_status TEXT NOT NULL DEFAULT 'active'
        CHECK (account_status IN ('active', 'pending_deletion', 'suspended', 'expired', 'purged')),
    deletion_requested_at TIMESTAMPTZ,
    deletion_scheduled_for TIMESTAMPTZ,
    profile_completed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Emergency / Trusted Contacts
CREATE TABLE IF NOT EXISTS ws_emergency_contacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    uid TEXT NOT NULL REFERENCES ws_accounts(uid) ON DELETE CASCADE,
    name TEXT NOT NULL,
    relationship TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT,
    notify_sms BOOLEAN NOT NULL DEFAULT TRUE,
    notify_email BOOLEAN NOT NULL DEFAULT TRUE,
    verification_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (verification_status IN ('pending', 'verified', 'revoked')),
    share_passport_on_sos BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Safety Preferences
CREATE TABLE IF NOT EXISTS ws_safety_preferences (
    uid TEXT PRIMARY KEY REFERENCES ws_accounts(uid) ON DELETE CASCADE,
    sos_countdown_seconds INTEGER NOT NULL DEFAULT 5 CHECK (sos_countdown_seconds BETWEEN 3 AND 15),
    auto_share_location_on_sos BOOLEAN NOT NULL DEFAULT TRUE,
    journey_grace_minutes INTEGER NOT NULL DEFAULT 5 CHECK (journey_grace_minutes BETWEEN 1 AND 30),
    escalate_to_contacts_on_overdue BOOLEAN NOT NULL DEFAULT TRUE,
    discreet_mode BOOLEAN NOT NULL DEFAULT FALSE,
    country_code TEXT NOT NULL DEFAULT 'IN',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. SOS Incidents
CREATE TABLE IF NOT EXISTS ws_incidents (
    id TEXT PRIMARY KEY,
    uid TEXT NOT NULL REFERENCES ws_accounts(uid) ON DELETE CASCADE,
    incident_type TEXT NOT NULL DEFAULT 'sos',
    status TEXT NOT NULL DEFAULT 'created'
        CHECK (status IN (
            'created', 'processing', 'notification_pending',
            'notification_sent', 'partially_delivered', 'failed',
            'resolved', 'cancelled'
        )),
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    accuracy_meters DOUBLE PRECISION,
    location_session_id UUID,
    delivery_results JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Live Location Sharing Sessions
CREATE TABLE IF NOT EXISTS ws_location_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    uid TEXT NOT NULL REFERENCES ws_accounts(uid) ON DELETE CASCADE,
    share_token_hash TEXT NOT NULL UNIQUE,
    authorized_contact_ids UUID[] NOT NULL DEFAULT '{}',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Location Updates (linked to explicit session)
CREATE TABLE IF NOT EXISTS ws_location_updates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES ws_location_sessions(id) ON DELETE CASCADE,
    uid TEXT NOT NULL REFERENCES ws_accounts(uid) ON DELETE CASCADE,
    latitude DOUBLE PRECISION NOT NULL,
    longitude DOUBLE PRECISION NOT NULL,
    accuracy_meters DOUBLE PRECISION,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Safe Journeys
CREATE TABLE IF NOT EXISTS ws_journeys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    uid TEXT NOT NULL REFERENCES ws_accounts(uid) ON DELETE CASCADE,
    origin TEXT NOT NULL,
    destination TEXT NOT NULL,
    expected_arrival_at TIMESTAMPTZ NOT NULL,
    check_in_interval_minutes INTEGER NOT NULL DEFAULT 15,
    next_check_in_at TIMESTAMPTZ NOT NULL,
    grace_until TIMESTAMPTZ,
    contact_ids UUID[] NOT NULL DEFAULT '{}',
    escalation_policy TEXT NOT NULL DEFAULT 'notify_selected_contacts'
        CHECK (escalation_policy IN ('remind_only', 'notify_selected_contacts')),
    status TEXT NOT NULL DEFAULT 'planned'
        CHECK (status IN ('planned', 'active', 'check_in_due', 'overdue', 'completed', 'cancelled')),
    escalation_delivery JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. Safety & Abuse Reports
CREATE TABLE IF NOT EXISTS ws_reports (
    id TEXT PRIMARY KEY,
    uid TEXT NOT NULL REFERENCES ws_accounts(uid) ON DELETE CASCADE,
    report_type TEXT NOT NULL,
    area_label TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'submitted'
        CHECK (status IN ('submitted', 'under_review', 'resolved', 'dismissed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. Verified Support Services Directory
CREATE TABLE IF NOT EXISTS ws_support_services (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    location TEXT NOT NULL,
    country_code TEXT NOT NULL DEFAULT 'IN',
    phone TEXT,
    email TEXT,
    official_website TEXT,
    verification_status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (verification_status IN ('verified', 'pending_review', 'unverified')),
    verified_by TEXT,
    last_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. Admin Audit Logs (immutable append-only)
CREATE TABLE IF NOT EXISTS ws_admin_audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_uid TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. Admin 2FA Credentials (service_role only; secrets AES-GCM encrypted)
CREATE TABLE IF NOT EXISTS ws_admin_credentials (
    uid TEXT PRIMARY KEY,
    totp_secret_enc TEXT,
    totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_totp_step BIGINT NOT NULL DEFAULT 0,
    enrolled_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 12. Admin Revocable Sessions (service_role only; backed by HttpOnly cookies)
CREATE TABLE IF NOT EXISTS ws_admin_sessions (
    jti TEXT PRIMARY KEY,
    uid TEXT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enable Row Level Security on all tables
ALTER TABLE ws_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_emergency_contacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_safety_preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_location_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_location_updates ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_journeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_support_services ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_admin_audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_admin_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE ws_admin_sessions ENABLE ROW LEVEL SECURITY;

-- Strict RLS Policies (user owns their own UID; no anon access to private tables)
CREATE POLICY "ws_accounts_self_select" ON ws_accounts
    FOR SELECT USING (auth.uid()::text = uid AND account_status NOT IN ('purged', 'expired'));
CREATE POLICY "ws_accounts_self_update" ON ws_accounts
    FOR UPDATE USING (auth.uid()::text = uid AND account_status NOT IN ('purged', 'expired'));

CREATE POLICY "ws_contacts_owner" ON ws_emergency_contacts
    FOR ALL USING (auth.uid()::text = uid);

CREATE POLICY "ws_prefs_owner" ON ws_safety_preferences
    FOR ALL USING (auth.uid()::text = uid);

CREATE POLICY "ws_incidents_owner" ON ws_incidents
    FOR ALL USING (auth.uid()::text = uid);

CREATE POLICY "ws_location_sessions_owner" ON ws_location_sessions
    FOR ALL USING (auth.uid()::text = uid);

CREATE POLICY "ws_location_updates_owner" ON ws_location_updates
    FOR ALL USING (
        auth.uid()::text = uid
        AND EXISTS (
            SELECT 1 FROM ws_location_sessions s
            WHERE s.id = session_id
              AND s.is_active = TRUE
              AND s.revoked_at IS NULL
              AND s.expires_at > NOW()
        )
    );

CREATE POLICY "ws_journeys_owner" ON ws_journeys
    FOR ALL USING (auth.uid()::text = uid);

CREATE POLICY "ws_reports_owner" ON ws_reports
    FOR ALL USING (auth.uid()::text = uid);

-- Public read-only for verified support services only
CREATE POLICY "ws_support_services_public_verified" ON ws_support_services
    FOR SELECT USING (verification_status = 'verified');

-- Admin audit logs, credentials, and sessions: no client/anon access at all (service_role only)
CREATE POLICY "ws_admin_audit_deny_all" ON ws_admin_audit_logs
    FOR ALL USING (FALSE);
CREATE POLICY "ws_admin_credentials_deny_all" ON ws_admin_credentials
    FOR ALL USING (FALSE);
CREATE POLICY "ws_admin_sessions_deny_all" ON ws_admin_sessions
    FOR ALL USING (FALSE);
