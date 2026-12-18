# WomenSafe AI — Privacy-First Women's Safety Platform

A modern, empowering, privacy-first women's safety platform built with **React 19 + Vite + Tailwind CSS 4 + Firebase Authentication** on the frontend and **FastAPI + Supabase (RLS)** on the backend, ready for **Vercel** deployment.

With **zero API keys configured**, WomenSafe AI runs cleanly in **Guest Demo** mode with deterministic safety workflows.

## Architecture Overview

- **Frontend (`frontend/`)**:
  - `src/index.css`: Light & dark theme tokens (`ws_theme` in `localStorage`), `Inter` + `IBM Plex Mono`, 44px touch targets, `:focus-visible` rings, reduced-motion, safe-area & print stylesheet, 360px+ responsive layouts.
  - `src/components/ui.jsx`: Reusable accessible components (`Card`, `SectionHeader`, `InputField`, `UserAvatar`, `ToastHost`, `BrandMark`, `EmergencyButton`, `SafetyStatusIndicator`, `LocationStatus`, `EmergencyContactCard`, `SafetyTimer`, `IncidentCard`, `VerifiedBadge`, `FormattedText`).
  - `src/components/LandingPage.jsx`: Sticky nav, hero, interactive AI Safety Assistant preview, safety status preview, capabilities, privacy commitments, Guest Demo entry.
  - `src/components/AuthGate.jsx`: Email screening, 6-digit OTP verification, Google Sign-In, required safety profile gate, 14-day deletion recovery.
  - `src/components/Dashboard.jsx`: Top bar, sidebar groups, mobile bottom nav, Overview, SOS & Emergency (with India `112` / `181`), Live Location Sharing, Safe Journey check-ins, Trusted Contacts, Personal Safety Passport, AI Safety Assistant, Verified Support Services, Settings.
  - `src/components/StealthAdmin.jsx`: Hidden configurable route (`VITE_STEALTH_ADMIN_PATH`), disabled unless configured, requiring both Firebase admin identity and server-side passkey.

- **Backend (`backend/`)**:
  - `main.py` & `api/index.py`: FastAPI app and Vercel serverless entrypoint.
  - `security.py`: Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`), payload limits, sliding-window rate limiting, Firebase ID token verification (fail closed), HMAC-SHA256 signing & constant-time comparisons.
  - `email_screening.py`: Syntax, reserved/disposable domain rejection, typo suggestions, DNS MX check.
  - `routes_auth.py`: Email screening, OTP challenge/verify (Resend -> SMTP -> Firebase fallback), session gate, profile completion, 14-day deletion & recovery, JSON data export.
  - `routes_safety.py`: Deterministic SOS, explicit location sharing with expiring/revocable tokens, Safe Journey check-ins, deterministic AI safety screening & fallback, verified support services.
  - `routes_admin.py`: Stealth Admin Console with 2FA and immutable `ws_admin_audit_logs`.
  - `supabase_schema.sql`: Complete PostgreSQL schema with strict Row Level Security (RLS) policies.

## Local Development

### 1. Frontend
```bash
cd frontend
npm install
npm run dev
```

### 2. Backend (optional for full API mode; Guest Demo works even without it)
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

### 3. Tests, Lint & Build
```bash
# Frontend
cd frontend && npm run lint && npm run build

# Backend
cd backend && pytest
```

## Environment Variables & Deployment

Copy `.env.example` to `frontend/.env` (for `VITE_*` keys) and `backend/.env` (for server-side secrets), or configure them in [Vercel Dashboard](https://vercel.com/dashboard) (*Project → Settings → Environment Variables* with protected visibility). Never expose server secrets in `VITE_*` variables.

### Where to Fetch Credentials

| Service | Purpose | Source Link |
| :--- | :--- | :--- |
| **Firebase Console** | Auth (`VITE_FIREBASE_*`), Admin SDK (`FIREBASE_SERVICE_ACCOUNT_JSON`), Admin UIDs | [console.firebase.google.com](https://console.firebase.google.com/) |
| **Supabase Dashboard** | Database (`SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`) | [supabase.com/dashboard](https://supabase.com/dashboard) |
| **Resend** | Email OTP & SOS email (`RESEND_API_KEY`, `RESEND_FROM_EMAIL`) | [resend.com/api-keys](https://resend.com/api-keys) · [resend.com/domains](https://resend.com/domains) |
| **Google App Passwords** | Optional SMTP email fallback (`SMTP_*`) | [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords) |
| **Twilio Console** | SMS SOS alerts (`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER`) | [console.twilio.com](https://console.twilio.com/) |
| **Google AI Studio** | Optional AI Safety Assistant (`GEMINI_API_KEY`) | [aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey) · [Models Docs](https://ai.google.dev/gemini-api/docs/models) |
| **Local Secrets** | `OTP_HMAC_SECRET` & `ADMIN_SESSION_SECRET` | Run `openssl rand -hex 32` or `python3 -c "import secrets; print(secrets.token_hex(32))"` |

Apply `backend/supabase_schema.sql` in your [Supabase SQL Editor](https://supabase.com/dashboard) before enabling cloud persistence.
