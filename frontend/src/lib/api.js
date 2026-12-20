const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '');

export async function apiRequest(
  path,
  { method = 'GET', body = null, token = null, headers = {}, credentials = 'same-origin' } = {}
) {
  const reqHeaders = {
    'Content-Type': 'application/json',
    ...headers,
  };
  if (token) {
    reqHeaders.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    method,
    credentials,
    headers: reqHeaders,
    body: body ? JSON.stringify(body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

export function cacheUserPreferences(uid, prefs) {
  if (!uid) return;
  try {
    localStorage.setItem(`ws_safety_preferences_${uid}`, JSON.stringify(prefs));
  } catch {
    // ignore storage quota errors
  }
}

export function cacheProfileMetadata(uid, account) {
  if (!uid || !account) return;
  try {
    localStorage.setItem(`ws_profile_${uid}`, JSON.stringify({
      full_name: account.full_name,
      preferred_language: account.preferred_language,
    }));
    localStorage.setItem(`ws_verified_${uid}`, String(Boolean(account.email_verified)));
    localStorage.setItem(`ws_account_status_${uid}`, account.account_status || 'active');
  } catch {
    // ignore
  }
}

export function clearUserCaches(uid) {
  if (!uid) return;
  try {
    localStorage.removeItem('ws_pending_signup');
    localStorage.removeItem(`ws_profile_${uid}`);
    localStorage.removeItem(`ws_verified_${uid}`);
    localStorage.removeItem(`ws_account_status_${uid}`);
    localStorage.removeItem(`ws_safety_preferences_${uid}`);
  } catch {
    // ignore
  }
}

export const DEMO_VERIFIED_SERVICES = [
  {
    id: 'svc-in-112',
    name: 'Emergency Response Support System (ERSS)',
    category: 'Police & Emergency',
    location: 'Pan-India',
    phone: '112',
    official_website: 'https://112.gov.in',
    verification_status: 'verified',
    last_verified_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'svc-in-181',
    name: 'Women Helpline (All India)',
    category: "Women's Helpline",
    location: 'Pan-India',
    phone: '181',
    official_website: 'https://wcd.nic.in',
    verification_status: 'verified',
    last_verified_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'svc-in-ncw',
    name: 'National Commission for Women (NCW) 24x7 Helpline',
    category: 'Government Support',
    location: 'New Delhi / Pan-India',
    phone: '7827170170',
    official_website: 'https://www.ncw.gov.in',
    verification_status: 'verified',
    last_verified_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'svc-in-1930',
    name: 'National Cyber Crime Helpline',
    category: 'Cyber Safety & Legal',
    location: 'Pan-India',
    phone: '1930',
    official_website: 'https://cybercrime.gov.in',
    verification_status: 'verified',
    last_verified_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'svc-in-nalsa',
    name: 'National Legal Services Authority (NALSA)',
    category: 'Legal Assistance',
    location: 'Pan-India',
    phone: '15100',
    official_website: 'https://nalsa.gov.in',
    verification_status: 'verified',
    last_verified_at: '2026-12-01T00:00:00Z',
  },
];
