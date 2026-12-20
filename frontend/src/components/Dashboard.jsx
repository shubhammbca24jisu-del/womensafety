import React, { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  Compass,
  Download,
  FileWarning,
  Home,
  Info,
  Loader2,
  LogOut,
  MapPin,
  Moon,
  PhoneCall,
  Send,
  Settings as SettingsIcon,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
  UserCheck,
  Users,
} from 'lucide-react';
import {
  BrandMark,
  Card,
  EmergencyButton,
  EmergencyContactCard,
  FormattedText,
  IncidentCard,
  InputField,
  LocationStatus,
  SafetyStatusIndicator,
  SafetyTimer,
  SectionHeader,
  UserAvatar,
  VerifiedBadge,
  formatPhone10,
} from './ui';
import { apiRequest, cacheUserPreferences, DEMO_VERIFIED_SERVICES } from '../lib/api';

const SIDEBAR_GROUPS = [
  {
    title: 'Core Safety',
    items: [
      { id: 'overview', label: 'Overview', icon: Home },
      { id: 'sos', label: 'SOS & Emergency', icon: ShieldAlert },
      { id: 'location', label: 'Live Location', icon: MapPin },
      { id: 'journey', label: 'Safe Journey', icon: Compass },
    ],
  },
  {
    title: 'Personal Protection',
    items: [
      { id: 'contacts', label: 'Trusted Contacts', icon: Users },
      { id: 'passport', label: 'Safety Profile', icon: UserCheck },
      { id: 'emergency_info', label: 'Emergency Information', icon: Info },
      { id: 'history', label: 'Safety History', icon: FileWarning },
    ],
  },
  {
    title: 'Support',
    items: [
      { id: 'assistant', label: 'AI Safety Assistant', icon: Bot },
      { id: 'services', label: 'Nearby Support Services', icon: PhoneCall },
      { id: 'organizations', label: 'Verified Organizations', icon: ShieldCheck },
      { id: 'settings', label: 'Settings', icon: SettingsIcon },
    ],
  },
];

export default function Dashboard({
  isDemo,
  firebaseUser,
  sessionGate,
  theme,
  onToggleTheme,
  onSignOut,
  onToast,
  onRefreshGate,
}) {
  const [activeTab, setActiveTab] = useState('overview');
  const [safetyStatus, setSafetyStatus] = useState('safe');
  const [sosLoading, setSosLoading] = useState(false);

  // Domain state (hydrated from API when authenticated, or local Demo state)
  const [contacts, setContacts] = useState(
    isDemo
      ? [
          {
            id: 'demo-c1',
            name: 'Ananya Sharma',
            relationship: 'Sister',
            phone: '+919811001122',
            email: 'ananya@example.org',
            verification_status: 'verified',
            share_passport_on_sos: true,
          },
        ]
      : []
  );
  const [incidents, setIncidents] = useState([]);
  const [journeys, setJourneys] = useState([]);
  const [reports, setReports] = useState([]);
  const [services, setServices] = useState(DEMO_VERIFIED_SERVICES);

  // Explicit live location sharing state (NEVER continuous by default)
  const [locationSession, setLocationSession] = useState(null);
  const [coords, setCoords] = useState(null);
  const [locationError, setLocationError] = useState('');
  const [locationLoading, setLocationLoading] = useState(false);

  // Forms
  const [newContact, setNewContact] = useState({ name: '', relationship: 'Family', phone: '+91', email: '' });
  const [newJourney, setNewJourney] = useState({
    origin: '',
    destination: '',
    expected_arrival_minutes: 45,
    check_in_interval_minutes: 15,
    escalation_policy: 'notify_selected_contacts',
  });
  const [newReport, setNewReport] = useState({ report_type: 'Harassment / Unsafe Area', area_label: '', description: '' });

  // AI Safety Assistant
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [messages, setMessages] = useState([
    {
      id: 'welcome',
      role: 'assistant',
      text: 'Hello. I am your **WomenSafe AI** companion. Ask about planning a safer commute, using SOS, or verified support resources. In immediate danger, call **112** or use the **SOS** button.',
      immediate_danger: false,
    },
  ]);

  // Preferences & Deletion
  const [prefs, setPrefs] = useState({
    sos_countdown_seconds: 4,
    auto_share_location_on_sos: false,
    journey_grace_minutes: 5,
    discreet_mode: false,
  });
  const [deletePhrase, setDeletePhrase] = useState('');
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [upgradeLoading, setUpgradeLoading] = useState(false);

  const account = isDemo
    ? {
        uid: 'guest-demo',
        full_name: 'Guest Demo User',
        email: 'demo@local.preview',
        phone: '+91 ••••••••••',
        preferred_language: 'en',
        blood_group: 'O+',
        emergency_notes: 'Local demo mode — no cloud data stored.',
        accessibility_needs: 'None specified',
      }
    : sessionGate?.account || {};

  const getToken = useCallback(async () => {
    if (isDemo || !firebaseUser) return null;
    return firebaseUser.getIdToken();
  }, [isDemo, firebaseUser]);

  // Load initial data
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const svcRes = await apiRequest('/api/safety/services?country_code=IN');
        if (active && Array.isArray(svcRes.services) && svcRes.services.length) {
          setServices(svcRes.services);
        }
      } catch {
        // fallback to DEMO_VERIFIED_SERVICES
      }

      if (isDemo) return;
      try {
        const token = await getToken();
        const [cRes, iRes, jRes, rRes] = await Promise.all([
          apiRequest('/api/safety/contacts', { token }),
          apiRequest('/api/safety/incidents', { token }),
          apiRequest('/api/safety/journeys', { token }),
          apiRequest('/api/safety/reports', { token }),
        ]);
        if (!active) return;
        setContacts(cRes.contacts || []);
        setIncidents(iRes.incidents || []);
        setJourneys(jRes.journeys || []);
        setReports(rRes.reports || []);
      } catch (err) {
        if (active) onToast(err.message, 'error');
      }
    })();
    return () => {
      active = false;
    };
  }, [isDemo, getToken, onToast]);

  const requestBrowserCoords = () =>
    new Promise((resolve) => {
      if (!navigator.geolocation) {
        resolve({ error: 'Geolocation is not supported by this browser.' });
        return;
      }
      navigator.geolocation.getCurrentPosition(
        (pos) =>
          resolve({
            latitude: pos.coords.latitude,
            longitude: pos.coords.longitude,
            accuracy_meters: pos.coords.accuracy,
          }),
        () => resolve({ error: 'Location permission denied or unavailable. Use manual area description instead.' }),
        { enableHighAccuracy: true, timeout: 6000 }
      );
    });

  // Deterministic SOS Activation
  const handleTriggerSos = useCallback(async () => {
    setSosLoading(true);
    setSafetyStatus('emergency_active');
    try {
      let geo = null;
      if (prefs.auto_share_location_on_sos) {
        const res = await requestBrowserCoords();
        if (!res.error) geo = res;
      }

      if (isDemo) {
        const demoIncident = {
          id: `INC-DEMO-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
          incident_type: 'sos',
          status: contacts.length ? 'notification_pending' : 'failed',
          created_at: new Date().toISOString(),
          delivery_results: contacts.map((c) => ({
            contact_name: c.name,
            channel: 'sms',
            status: 'demo_simulated_pending',
          })),
        };
        setIncidents((prev) => [demoIncident, ...prev]);
        onToast(
          `Demo SOS created (${demoIncident.id}). In Guest Demo no real SMS/calls are sent — call 112 for real emergencies.`,
          'warning'
        );
        return;
      }

      const token = await getToken();
      const res = await apiRequest('/api/safety/sos', {
        method: 'POST',
        token,
        body: {
          latitude: geo?.latitude ?? null,
          longitude: geo?.longitude ?? null,
          accuracy_meters: geo?.accuracy_meters ?? null,
          share_location: Boolean(geo),
        },
      });
      setIncidents((prev) => [res.incident, ...prev]);
      const st = res.incident?.status;
      onToast(
        st === 'notification_sent'
          ? `SOS ${res.incident.id} sent to trusted contacts.`
          : `SOS ${res.incident.id} recorded (${st.replace(/_/g, ' ')}). Call 112 if in immediate danger.`,
        st === 'notification_sent' ? 'success' : 'warning'
      );
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setSosLoading(false);
    }
  }, [isDemo, getToken, contacts, prefs.auto_share_location_on_sos, onToast]);

  // Explicit Location Sharing
  const handleStartLocation = async () => {
    setLocationError('');
    setLocationLoading(true);
    try {
      const geo = await requestBrowserCoords();
      if (geo.error) {
        setLocationError(geo.error);
        setLocationLoading(false);
        return;
      }
      setCoords({ ...geo, updated_at: new Date().toISOString() });

      if (isDemo) {
        setLocationSession({
          id: 'demo-loc',
          share_token: 'demo-local-only',
          expires_at: new Date(Date.now() + 60 * 60000).toISOString(),
          is_active: true,
        });
        onToast('Demo location sharing started (local browser only).', 'success');
        return;
      }

      const token = await getToken();
      const res = await apiRequest('/api/safety/location/start', {
        method: 'POST',
        token,
        body: {
          duration_minutes: 60,
          authorized_contact_ids: contacts.map((c) => c.id),
          consent_confirmed: true,
        },
      });
      await apiRequest(`/api/safety/location/${res.session.id}/update`, {
        method: 'POST',
        token,
        body: geo,
      });
      setLocationSession({ ...res.session, share_token: res.share_token });
      onToast('Live location sharing active for 60 minutes.', 'success');
    } catch (err) {
      setLocationError(err.message);
    } finally {
      setLocationLoading(false);
    }
  };

  const handleStopLocation = async () => {
    if (!locationSession) return;
    setLocationLoading(true);
    try {
      if (!isDemo) {
        const token = await getToken();
        await apiRequest(`/api/safety/location/${locationSession.id}/stop`, {
          method: 'POST',
          token,
        });
      }
      setLocationSession(null);
      setCoords(null);
      onToast('Location sharing stopped and link revoked.', 'success');
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setLocationLoading(false);
    }
  };

  // Trusted Contacts
  const handleAddContact = async (e) => {
    e.preventDefault();
    if (isDemo) {
      setContacts((prev) => [
        ...prev,
        { id: `demo-${Date.now()}`, ...newContact, verification_status: 'pending' },
      ]);
      setNewContact({ name: '', relationship: 'Family', phone: '+91', email: '' });
      onToast('Contact added to local demo.', 'success');
      return;
    }
    try {
      const token = await getToken();
      const res = await apiRequest('/api/safety/contacts', {
        method: 'POST',
        token,
        body: newContact,
      });
      setContacts((prev) => [...prev, res.contact]);
      setNewContact({ name: '', relationship: 'Family', phone: '+91', email: '' });
      onToast('Trusted contact added.', 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  const handleRemoveContact = async (id) => {
    if (!window.confirm('Revoke this trusted contact? They will no longer receive alerts.')) return;
    if (isDemo) {
      setContacts((prev) => prev.filter((c) => c.id !== id));
      onToast('Contact revoked.', 'success');
      return;
    }
    try {
      const token = await getToken();
      await apiRequest(`/api/safety/contacts/${id}`, { method: 'DELETE', token });
      setContacts((prev) => prev.filter((c) => c.id !== id));
      onToast('Contact revoked.', 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  // Safe Journey
  const handleCreateJourney = async (e) => {
    e.preventDefault();
    if (isDemo) {
      const now = Date.now();
      setJourneys((prev) => [
        {
          id: `jrn-${now}`,
          ...newJourney,
          status: 'active',
          next_check_in_at: new Date(now + newJourney.check_in_interval_minutes * 60000).toISOString(),
          expected_arrival_at: new Date(now + newJourney.expected_arrival_minutes * 60000).toISOString(),
        },
        ...prev,
      ]);
      setNewJourney({ ...newJourney, origin: '', destination: '' });
      onToast('Safe Journey started in Demo mode.', 'success');
      return;
    }
    try {
      const token = await getToken();
      const res = await apiRequest('/api/safety/journeys', {
        method: 'POST',
        token,
        body: { ...newJourney, contact_ids: contacts.map((c) => c.id) },
      });
      setJourneys((prev) => [res.journey, ...prev]);
      setNewJourney({ ...newJourney, origin: '', destination: '' });
      onToast('Safe Journey started.', 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  const handleJourneyCheckIn = async (id) => {
    if (isDemo) {
      setJourneys((prev) =>
        prev.map((j) =>
          j.id === id
            ? {
                ...j,
                status: 'active',
                next_check_in_at: new Date(Date.now() + j.check_in_interval_minutes * 60000).toISOString(),
              }
            : j
        )
      );
      onToast('Check-in confirmed.', 'success');
      return;
    }
    try {
      const token = await getToken();
      const res = await apiRequest(`/api/safety/journeys/${id}/check-in`, { method: 'POST', token });
      setJourneys((prev) => prev.map((j) => (j.id === id ? res.journey : j)));
      onToast('Check-in confirmed.', 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  const handleCompleteJourney = async (id) => {
    if (isDemo) {
      setJourneys((prev) => prev.map((j) => (j.id === id ? { ...j, status: 'completed' } : j)));
      onToast('Journey marked completed.', 'success');
      return;
    }
    try {
      const token = await getToken();
      const res = await apiRequest(`/api/safety/journeys/${id}/complete`, { method: 'POST', token });
      setJourneys((prev) => prev.map((j) => (j.id === id ? res.journey : j)));
      onToast('Journey completed.', 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  // AI Safety Assistant
  const handleSendChat = async (e) => {
    e.preventDefault();
    const q = chatInput.trim();
    if (!q) return;
    setChatInput('');
    setMessages((prev) => [...prev, { id: `u-${Date.now()}`, role: 'user', text: q }]);
    setChatLoading(true);
    try {
      const res = await apiRequest('/api/safety/assistant', {
        method: 'POST',
        body: { message: q, country_code: 'IN' },
      });
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          text: res.reply,
          immediate_danger: Boolean(res.immediate_danger),
        },
      ]);
    } catch {
      const danger = /\b(help|sos|attack|stalking|threat|danger|assault|following)\b/i.test(q);
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          immediate_danger: danger,
          text: danger
            ? '**Immediate safety comes first.** Call **112** or activate **SOS** immediately.'
            : 'AI service is currently offline. Use **Safe Journey** for check-ins, or call **112** / **181** for verified emergency help.',
        },
      ]);
    } finally {
      setChatLoading(false);
    }
  };

  // Reports
  const handleCreateReport = async (e) => {
    e.preventDefault();
    if (isDemo) {
      setReports((prev) => [
        {
          id: `REP-DEMO-${Math.random().toString(36).slice(2, 5).toUpperCase()}`,
          ...newReport,
          status: 'submitted',
          created_at: new Date().toISOString(),
        },
        ...prev,
      ]);
      setNewReport({ ...newReport, area_label: '', description: '' });
      onToast('Report logged in local demo.', 'success');
      return;
    }
    try {
      const token = await getToken();
      const res = await apiRequest('/api/safety/reports', {
        method: 'POST',
        token,
        body: newReport,
      });
      setReports((prev) => [res.report, ...prev]);
      setNewReport({ ...newReport, area_label: '', description: '' });
      onToast('Safety report submitted.', 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  // Data Export & Account Deletion
  const handleExportData = async () => {
    try {
      const data = isDemo
        ? { mode: 'guest_demo', contacts, incidents, journeys, reports }
        : await apiRequest('/api/auth/account/export', { token: await getToken() });
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `womensafe-export-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      onToast('Personal data exported.', 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  const handleRequestDeletion = async (e) => {
    e.preventDefault();
    if (isDemo) {
      onToast('Guest Demo stores no cloud account data.', 'info');
      return;
    }
    try {
      const token = await getToken();
      await apiRequest('/api/auth/account/delete-request', {
        method: 'POST',
        token,
        body: { confirm_phrase: deletePhrase },
      });
      onToast('Account scheduled for deletion (14-day recovery window).', 'warning');
      await onRefreshGate();
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  const handleUpgradeTrialAccount = async () => {
    if (isDemo) return;
    setUpgradeLoading(true);
    try {
      const token = await getToken();
      await apiRequest('/api/auth/account/upgrade', {
        method: 'POST',
        token,
      });
      onToast('Account upgraded to a permanent full account.', 'success');
      await onRefreshGate();
    } catch (err) {
      onToast(err.message, 'error');
    } finally {
      setUpgradeLoading(false);
    }
  };

  const isTrialAccount = !isDemo && sessionGate?.account_tier === 'trial_14d';
  const trialDaysLeft = sessionGate?.trial_days_remaining;
  const trialExpiresAt = sessionGate?.trial_expires_at || account?.trial_expires_at;

  const activeJourney = journeys.find((j) => j.status === 'active' || j.status === 'check_in_due');

  return (
    <div className="min-h-screen bg-[var(--bg-page)] pb-20 lg:pb-8">
      {/* Top Bar */}
      <header className="no-print liquid-glass-strong sticky top-0 z-30 border-b border-[var(--border-hairline)]">
        <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-2 px-3 py-2.5 sm:gap-3 sm:px-6">
          <div className="flex items-center gap-6">
            <BrandMark compact />
            <nav className="hidden items-center gap-1 md:flex" aria-label="Primary navigation">
              {[
                ['overview', 'Dashboard'],
                ['location', 'Safety Map'],
                ['journey', 'Journey'],
                ['contacts', 'Contacts'],
                ['history', 'Reports'],
              ].map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setActiveTab(id)}
                  className={`touch-target rounded-[8px] px-3 py-1.5 text-[13px] font-medium ${
                    activeTab === id
                      ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </nav>
          </div>

          <div className="flex items-center gap-2">
            {isDemo && (
              <span className="hidden rounded-full bg-[var(--warning-soft)] px-2.5 py-1 text-[11px] font-medium text-[var(--warning)] sm:inline-block">
                Guest Demo
              </span>
            )}
            <EmergencyButton
              size="compact"
              loading={sosLoading}
              countdownSeconds={prefs.sos_countdown_seconds}
              onTrigger={handleTriggerSos}
            />
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
              className="touch-target flex items-center justify-center rounded-[10px] border border-[var(--border-hairline)] px-2.5 text-[var(--text-secondary)]"
            >
              {theme === 'light' ? <Moon size={16} strokeWidth={1.5} /> : <Sun size={16} strokeWidth={1.5} />}
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('passport')}
              aria-label="Open Personal Safety Passport"
              className="rounded-full"
            >
              <UserAvatar name={account.full_name || 'User'} photoUrl={account.photo_url} size="sm" />
            </button>
          </div>
        </div>
      </header>

      {/* Main Layout */}
      <div className="mx-auto grid max-w-[1440px] gap-5 px-3 py-5 sm:gap-6 sm:px-6 sm:py-6 lg:grid-cols-12">
        {/* Desktop Sidebar */}
        <aside className="no-print hidden space-y-5 lg:col-span-3 lg:block xl:col-span-2">
          {SIDEBAR_GROUPS.map((group) => (
            <div key={group.title} className="space-y-1">
              <p className="px-3 text-[12px] font-medium text-[var(--text-muted)]">
                {group.title}
              </p>
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveTab(item.id)}
                    className={`touch-target flex w-full items-center gap-2.5 rounded-[10px] px-3 py-2 text-left text-[13px] font-medium ${
                      activeTab === item.id
                        ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    <Icon size={16} strokeWidth={1.5} />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          ))}
          <button
            type="button"
            onClick={onSignOut}
            className="touch-target flex w-full items-center gap-2.5 rounded-[10px] px-3 py-2 text-left text-[13px] font-medium text-[var(--negative)] hover:bg-[var(--negative-soft)]"
          >
            <LogOut size={16} strokeWidth={1.5} />
            <span>{isDemo ? 'Exit Demo' : 'Sign Out'}</span>
          </button>
        </aside>

        {/* Workspace Content */}
        <main key={activeTab} className="ws-panel-enter min-w-0 space-y-5 lg:col-span-9 xl:col-span-10">
          {isTrialAccount && (
            <Card className="flex flex-wrap items-center justify-between gap-3 border-[var(--warning)]/35 bg-[var(--warning-soft)]">
              <div className="space-y-0.5 text-[13px]">
                <p className="font-semibold text-[var(--text-primary)]">
                  14-Day Trial Account · {trialDaysLeft ?? 14} day(s) remaining
                </p>
                <p className="text-[12px] text-[var(--text-secondary)]">
                  Expires and scrubs personal data on{' '}
                  <span className="font-mono">
                    {trialExpiresAt ? new Date(trialExpiresAt).toLocaleDateString() : 'day 14'}
                  </span>{' '}
                  unless upgraded.
                </p>
              </div>
              <button
                type="button"
                onClick={handleUpgradeTrialAccount}
                disabled={upgradeLoading}
                className="touch-target rounded-[10px] bg-[var(--accent)] px-4 py-2 text-[13px] font-semibold text-[var(--accent-fg)]"
              >
                {upgradeLoading ? 'Upgrading...' : 'Upgrade to Full Account'}
              </button>
            </Card>
          )}

          {activeTab === 'overview' && (
            <>
              {/* 1. Current Safety Status + 2. Large SOS Emergency Button */}
              <Card className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h1 className="text-[18px] font-semibold">
                      Welcome, {account.full_name || 'Companion'}
                    </h1>
                    <p className="text-[13px] text-[var(--text-secondary)]">
                      Your safety controls are ready. Emergency actions work without AI.
                    </p>
                  </div>
                  <SafetyStatusIndicator status={safetyStatus} />
                </div>
                <EmergencyButton
                  loading={sosLoading}
                  countdownSeconds={prefs.sos_countdown_seconds}
                  onTrigger={handleTriggerSos}
                />
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] bg-[var(--bg-raised)] px-3.5 py-2.5 text-[13px]">
                  <span>Local Emergency Helpline (India):</span>
                  <a
                    href="tel:112"
                    className="inline-flex items-center gap-1.5 font-mono font-semibold text-[var(--emergency)] underline"
                  >
                    <PhoneCall size={14} strokeWidth={1.5} />
                    <span>Call 112</span>
                  </a>
                </div>
              </Card>

              {/* 3. Active Journey & Check-in Countdown */}
              <Card className="space-y-3">
                <SectionHeader
                  title="Active Journey &amp; Check-in"
                  subtitle="Missed check-ins never assume danger automatically; they follow your escalation policy."
                  action={
                    <button
                      type="button"
                      onClick={() => setActiveTab('journey')}
                      className="text-[13px] font-medium text-[var(--accent)] hover:underline"
                    >
                      Manage
                    </button>
                  }
                />
                {activeJourney ? (
                  <div className="space-y-2.5">
                    <p className="text-[13px] font-medium">
                      {activeJourney.origin} → {activeJourney.destination}
                    </p>
                    <SafetyTimer targetIso={activeJourney.next_check_in_at} />
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => handleJourneyCheckIn(activeJourney.id)}
                        className="touch-target rounded-[10px] bg-[var(--positive)] px-4 py-2 text-[13px] font-semibold text-white"
                      >
                        I&apos;m Safe — Check In
                      </button>
                      <button
                        type="button"
                        onClick={() => handleCompleteJourney(activeJourney.id)}
                        className="touch-target rounded-[10px] border border-[var(--border-strong)] px-4 py-2 text-[13px] font-medium"
                      >
                        Arrived Safely
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-[13px] text-[var(--text-secondary)]">
                    No active journey. Start one before travelling to enable timed check-ins.
                  </p>
                )}
              </Card>

              {/* 4. Trusted Contacts & 5. Location-sharing status */}
              <div className="grid gap-5 md:grid-cols-2">
                <Card className="space-y-3">
                  <SectionHeader
                    title="Trusted Contacts"
                    action={
                      <button
                        type="button"
                        onClick={() => setActiveTab('contacts')}
                        className="text-[13px] font-medium text-[var(--accent)] hover:underline"
                      >
                        Edit
                      </button>
                    }
                  />
                  {contacts.length ? (
                    <div className="space-y-2">
                      {contacts.slice(0, 2).map((c) => (
                        <EmergencyContactCard key={c.id} contact={c} />
                      ))}
                    </div>
                  ) : (
                    <p className="text-[13px] text-[var(--text-secondary)]">No trusted contacts added yet.</p>
                  )}
                </Card>

                <Card className="space-y-3">
                  <SectionHeader
                    title="Location-Sharing Status"
                    action={
                      <button
                        type="button"
                        onClick={() => setActiveTab('location')}
                        className="text-[13px] font-medium text-[var(--accent)] hover:underline"
                      >
                        Controls
                      </button>
                    }
                  />
                  <LocationStatus
                    sharing={Boolean(locationSession)}
                    lastUpdated={coords?.updated_at}
                    expiresAt={locationSession?.expires_at}
                  />
                </Card>
              </div>

              {/* 6. Recent Safety Activity */}
              <Card className="space-y-3">
                <SectionHeader title="Recent Safety Activity" />
                {incidents.length ? (
                  <div className="space-y-2.5">
                    {incidents.slice(0, 3).map((inc) => (
                      <IncidentCard key={inc.id} incident={inc} />
                    ))}
                  </div>
                ) : (
                  <p className="text-[13px] text-[var(--text-secondary)]">No recent SOS incidents.</p>
                )}
              </Card>

              {/* 7. AI Safety Assistant */}
              <Card className="space-y-3">
                <SectionHeader
                  title="AI Safety Assistant"
                  subtitle="Deterministic danger screening runs before every AI response."
                  action={
                    <button
                      type="button"
                      onClick={() => setActiveTab('assistant')}
                      className="text-[13px] font-medium text-[var(--accent)] hover:underline"
                    >
                      Open Full View
                    </button>
                  }
                />
                <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-3">
                  <FormattedText text={messages[messages.length - 1]?.text} />
                </div>
              </Card>
            </>
          )}

          {activeTab === 'sos' && (
            <Card className="space-y-4">
              <SectionHeader
                title="SOS &amp; Emergency Response"
                subtitle="Deterministic alerting with transparent per-channel delivery status."
              />
              <EmergencyButton
                loading={sosLoading}
                countdownSeconds={prefs.sos_countdown_seconds}
                onTrigger={handleTriggerSos}
              />
              <div className="rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-4 space-y-2">
                <p className="text-[13px] font-semibold">Emergency Numbers (India)</p>
                <div className="flex flex-wrap gap-3">
                  <a href="tel:112" className="touch-target inline-flex items-center gap-2 rounded-[10px] bg-[var(--emergency)] px-4 py-2 text-[13px] font-semibold text-white">
                    <PhoneCall size={15} strokeWidth={1.5} /> Call 112 (Emergency)
                  </a>
                  <a href="tel:181" className="touch-target inline-flex items-center gap-2 rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-card)] px-4 py-2 text-[13px] font-semibold">
                    <PhoneCall size={15} strokeWidth={1.5} /> Call 181 (Women Helpline)
                  </a>
                </div>
              </div>
              {incidents.map((inc) => (
                <IncidentCard key={inc.id} incident={inc} />
              ))}
            </Card>
          )}

          {activeTab === 'location' && (
            <Card className="space-y-4">
              <SectionHeader
                title="Privacy-First Live Location Sharing"
                subtitle="Explicitly controlled by you. Links expire automatically and can be revoked anytime."
              />
              <LocationStatus
                sharing={Boolean(locationSession)}
                lastUpdated={coords?.updated_at}
                expiresAt={locationSession?.expires_at}
              />
              {locationError && (
                <p role="alert" className="rounded-[10px] bg-[var(--negative-soft)] p-3 text-[13px] text-[var(--negative)]">
                  {locationError}
                </p>
              )}
              {coords && (
                <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-3 font-mono text-[12px]">
                  Coordinates: {coords.latitude.toFixed(5)}, {coords.longitude.toFixed(5)} (±{Math.round(coords.accuracy_meters || 0)}m)
                </div>
              )}
              <div className="flex flex-wrap gap-3">
                {!locationSession ? (
                  <button
                    type="button"
                    onClick={handleStartLocation}
                    disabled={locationLoading}
                    className="touch-target inline-flex items-center gap-2 rounded-[10px] bg-[var(--accent)] px-4 py-2.5 text-[13px] font-semibold text-[var(--accent-fg)]"
                  >
                    {locationLoading && <Loader2 size={15} className="ws-spinner" />}
                    <span>Consent &amp; Start 1-Hour Sharing</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={handleStopLocation}
                    disabled={locationLoading}
                    className="touch-target rounded-[10px] bg-[var(--negative)] px-4 py-2.5 text-[13px] font-semibold text-white"
                  >
                    Stop &amp; Revoke Sharing Link
                  </button>
                )}
              </div>
            </Card>
          )}

          {activeTab === 'journey' && (
            <Card className="space-y-5">
              <SectionHeader
                title="Safe Journey Check-ins"
                subtitle="Configure your route, check-in interval, and escalation policy."
              />
              <form onSubmit={handleCreateJourney} className="grid gap-3 sm:grid-cols-2">
                <InputField
                  id="j-origin"
                  label="Starting Point"
                  value={newJourney.origin}
                  onChange={(e) => setNewJourney({ ...newJourney, origin: e.target.value })}
                  required
                />
                <InputField
                  id="j-dest"
                  label="Destination"
                  value={newJourney.destination}
                  onChange={(e) => setNewJourney({ ...newJourney, destination: e.target.value })}
                  required
                />
                <InputField
                  id="j-eta"
                  label="Expected Arrival (minutes)"
                  type="number"
                  min={5}
                  max={720}
                  value={newJourney.expected_arrival_minutes}
                  onChange={(e) => setNewJourney({ ...newJourney, expected_arrival_minutes: Number(e.target.value) })}
                />
                <InputField
                  id="j-int"
                  label="Check-in Interval (minutes)"
                  type="number"
                  min={5}
                  max={120}
                  value={newJourney.check_in_interval_minutes}
                  onChange={(e) => setNewJourney({ ...newJourney, check_in_interval_minutes: Number(e.target.value) })}
                />
                <div className="sm:col-span-2">
                  <button
                    type="submit"
                    className="touch-target rounded-[10px] bg-[var(--accent)] px-5 py-2.5 text-[13px] font-semibold text-[var(--accent-fg)]"
                  >
                    Start Safe Journey
                  </button>
                </div>
              </form>

              <div className="space-y-3 border-t border-[var(--border-hairline)] pt-4">
                {journeys.map((j) => (
                  <div key={j.id} className="rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-4 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold">{j.origin} → {j.destination}</span>
                      <span className="rounded-full bg-[var(--bg-deep)] px-2.5 py-0.5 text-[11px] font-medium capitalize">
                        {j.status.replace(/_/g, ' ')}
                      </span>
                    </div>
                    {j.status === 'active' && (
                      <>
                        <SafetyTimer targetIso={j.next_check_in_at} />
                        <div className="flex gap-2">
                          <button
                            type="button"
                            onClick={() => handleJourneyCheckIn(j.id)}
                            className="touch-target rounded-[10px] bg-[var(--positive)] px-3.5 py-2 text-[12px] font-semibold text-white"
                          >
                            Check In Now
                          </button>
                          <button
                            type="button"
                            onClick={() => handleCompleteJourney(j.id)}
                            className="touch-target rounded-[10px] border border-[var(--border-strong)] px-3.5 py-2 text-[12px] font-medium"
                          >
                            Complete
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </Card>
          )}

          {activeTab === 'contacts' && (
            <Card className="space-y-5">
              <SectionHeader title="Trusted Contacts" subtitle="Manage who receives your SOS and journey alerts." />
              <form onSubmit={handleAddContact} className="grid gap-3 sm:grid-cols-2">
                <InputField
                  id="c-name"
                  label="Name"
                  value={newContact.name}
                  onChange={(e) => setNewContact({ ...newContact, name: e.target.value })}
                  required
                />
                <InputField
                  id="c-rel"
                  label="Relationship"
                  value={newContact.relationship}
                  onChange={(e) => setNewContact({ ...newContact, relationship: e.target.value })}
                  required
                />
                <InputField
                  id="c-phone"
                  label="Phone"
                  value={newContact.phone}
                  onChange={(e) => setNewContact({ ...newContact, phone: formatPhone10(e.target.value) })}
                  type="tel"
                  inputMode="numeric"
                  maxLength={13}
                  required
                />
                <InputField
                  id="c-email"
                  label="Email (Optional)"
                  type="email"
                  value={newContact.email}
                  onChange={(e) => setNewContact({ ...newContact, email: e.target.value })}
                />
                <div className="sm:col-span-2">
                  <button
                    type="submit"
                    className="touch-target rounded-[10px] bg-[var(--accent)] px-4 py-2.5 text-[13px] font-semibold text-[var(--accent-fg)]"
                  >
                    Add Trusted Contact
                  </button>
                </div>
              </form>
              <div className="space-y-2.5">
                {contacts.map((c) => (
                  <EmergencyContactCard key={c.id} contact={c} onRemove={handleRemoveContact} />
                ))}
              </div>
            </Card>
          )}

          {activeTab === 'passport' && (
            <Card className="space-y-4">
              <SectionHeader
                title="Personal Safety Passport"
                subtitle="Sensitive details are disclosed only to contacts you explicitly authorize."
              />
              <div className="flex items-center gap-4">
                <UserAvatar name={account.full_name || 'User'} photoUrl={account.photo_url} size="lg" />
                <div>
                  <h3 className="text-[16px] font-semibold">{account.full_name}</h3>
                  <p className="font-mono text-[12px] text-[var(--text-secondary)]">{account.phone || account.email}</p>
                </div>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-[10px] bg-[var(--bg-raised)] p-3">
                  <p className="text-[11px] text-[var(--text-muted)]">Blood Group (Optional)</p>
                  <p className="font-medium">{account.blood_group || 'Not specified'}</p>
                </div>
                <div className="rounded-[10px] bg-[var(--bg-raised)] p-3">
                  <p className="text-[11px] text-[var(--text-muted)]">Accessibility Requirements</p>
                  <p className="font-medium">{account.accessibility_needs || 'None specified'}</p>
                </div>
                <div className="rounded-[10px] bg-[var(--bg-raised)] p-3 sm:col-span-2">
                  <p className="text-[11px] text-[var(--text-muted)]">Relevant Emergency Information</p>
                  <p className="font-medium">{account.emergency_notes || 'None specified'}</p>
                </div>
              </div>
            </Card>
          )}

          {activeTab === 'emergency_info' && (
            <Card className="space-y-3">
              <SectionHeader title="Emergency Information &amp; Protocols" />
              <ul className="list-disc space-y-2 pl-5 text-[13px] text-[var(--text-secondary)]">
                <li><strong>India Emergency (ERSS):</strong> Dial <span className="font-mono font-semibold text-[var(--text-primary)]">112</span> for police, fire, or medical response.</li>
                <li><strong>Women Helpline:</strong> Dial <span className="font-mono font-semibold text-[var(--text-primary)]">181</span> for 24x7 support.</li>
                <li><strong>Cyber Crime Helpline:</strong> Dial <span className="font-mono font-semibold text-[var(--text-primary)]">1930</span> for online harassment or financial fraud.</li>
                <li>WomenSafe AI never contacts police automatically without explicit configuration and consent.</li>
              </ul>
            </Card>
          )}

          {activeTab === 'history' && (
            <Card className="space-y-5">
              <SectionHeader title="Safety History &amp; Incident Reports" />
              <form onSubmit={handleCreateReport} className="space-y-3">
                <InputField
                  id="r-area"
                  label="Area / Landmark"
                  value={newReport.area_label}
                  onChange={(e) => setNewReport({ ...newReport, area_label: e.target.value })}
                  required
                />
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="r-desc" className="text-[13px] font-medium">Description</label>
                  <textarea
                    id="r-desc"
                    rows={3}
                    value={newReport.description}
                    onChange={(e) => setNewReport({ ...newReport, description: e.target.value })}
                    className="rounded-[10px] border border-[var(--border-strong)] bg-[var(--input-bg)] p-3 text-[13px]"
                    required
                  />
                </div>
                <button
                  type="submit"
                  className="touch-target rounded-[10px] bg-[var(--accent)] px-4 py-2 text-[13px] font-semibold text-[var(--accent-fg)]"
                >
                  Submit Report
                </button>
              </form>
              <div className="space-y-2.5">
                {reports.map((r) => (
                  <div key={r.id} className="rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-3.5">
                    <div className="flex justify-between">
                      <span className="font-mono text-[12px] font-semibold">{r.id}</span>
                      <span className="text-[12px] text-[var(--text-muted)]">{r.status}</span>
                    </div>
                    <p className="mt-1 text-[13px] font-medium">{r.area_label}</p>
                    <p className="text-[12px] text-[var(--text-secondary)]">{r.description}</p>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {activeTab === 'assistant' && (
            <Card className="space-y-4">
              <SectionHeader
                title="AI Safety Assistant"
                subtitle="Deterministic screening runs first. If you are in danger, SOS and 112 are surfaced immediately."
              />
              <div className="max-h-96 space-y-3 overflow-y-auto rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-3.5">
                {messages.map((m) => (
                  <div
                    key={m.id}
                    className={`rounded-[10px] p-3 ${
                      m.role === 'user'
                        ? 'ml-auto max-w-[85%] bg-[var(--accent-soft)]'
                        : m.immediate_danger
                        ? 'border border-[var(--emergency)] bg-[var(--negative-soft)]'
                        : 'bg-[var(--bg-card)]'
                    }`}
                  >
                    <FormattedText text={m.text} />
                    {m.immediate_danger && (
                      <div className="mt-2.5 flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={handleTriggerSos}
                          className="touch-target rounded-[8px] bg-[var(--emergency)] px-3 py-1.5 text-[12px] font-semibold text-white"
                        >
                          Activate SOS
                        </button>
                        <a
                          href="tel:112"
                          className="touch-target inline-flex items-center rounded-[8px] border border-[var(--border-strong)] bg-[var(--bg-card)] px-3 py-1.5 text-[12px] font-semibold"
                        >
                          Call 112
                        </a>
                      </div>
                    )}
                  </div>
                ))}
              </div>
              <form onSubmit={handleSendChat} className="flex gap-2">
                <input
                  type="text"
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder="Ask for calm, practical safety guidance..."
                  className="touch-target flex-1 rounded-[10px] border border-[var(--border-strong)] bg-[var(--input-bg)] px-3.5 text-[13px]"
                />
                <button
                  type="submit"
                  disabled={chatLoading}
                  className="touch-target flex items-center gap-1.5 rounded-[10px] bg-[var(--accent)] px-4 text-[13px] font-semibold text-[var(--accent-fg)]"
                >
                  {chatLoading ? <Loader2 size={16} className="ws-spinner" /> : <Send size={16} strokeWidth={1.5} />}
                  <span>Send</span>
                </button>
              </form>
            </Card>
          )}

          {(activeTab === 'services' || activeTab === 'organizations') && (
            <Card className="space-y-4">
              <SectionHeader
                title="Verified Support Services &amp; Organizations"
                subtitle="Official helplines and verified support organizations."
              />
              <div className="grid gap-3 sm:grid-cols-2">
                {services.map((s) => (
                  <div key={s.id} className="rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-4 space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <h3 className="text-[14px] font-semibold">{s.name}</h3>
                      <VerifiedBadge />
                    </div>
                    <p className="text-[12px] text-[var(--text-secondary)]">
                      {s.category} · {s.location}
                    </p>
                    <div className="flex flex-wrap items-center gap-3 pt-1 text-[12px]">
                      {s.phone && (
                        <a href={`tel:${s.phone}`} className="font-mono font-semibold text-[var(--accent)] underline">
                          {s.phone}
                        </a>
                      )}
                      {s.official_website && (
                        <a
                          href={s.official_website}
                          target="_blank"
                          rel="noreferrer"
                          className="text-[var(--text-secondary)] underline"
                        >
                          Official Website
                        </a>
                      )}
                    </div>
                    <p className="font-mono text-[10px] text-[var(--text-muted)]">
                      Verified: {s.last_verified_at ? new Date(s.last_verified_at).toLocaleDateString() : 'Registry'}
                    </p>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {activeTab === 'settings' && (
            <div className="space-y-5">
              <Card className="space-y-4">
                <SectionHeader title="Safety Preferences &amp; Privacy" />
                <div className="grid gap-4 sm:grid-cols-2">
                  <InputField
                    id="pref-cd"
                    label="SOS Countdown Window (3–15s)"
                    type="number"
                    min={3}
                    max={15}
                    value={prefs.sos_countdown_seconds}
                    onChange={(e) => {
                      const next = { ...prefs, sos_countdown_seconds: Number(e.target.value) };
                      setPrefs(next);
                      cacheUserPreferences(account.uid, next);
                    }}
                  />
                  <label className="flex items-center gap-2.5 pt-6 text-[13px]">
                    <input
                      type="checkbox"
                      checked={prefs.auto_share_location_on_sos}
                      onChange={(e) => {
                        const next = { ...prefs, auto_share_location_on_sos: e.target.checked };
                        setPrefs(next);
                        cacheUserPreferences(account.uid, next);
                      }}
                    />
                    <span>Attach location on SOS (only if browser permission granted)</span>
                  </label>
                </div>
                <button
                  type="button"
                  onClick={handleExportData}
                  className="touch-target inline-flex items-center gap-2 rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-raised)] px-4 py-2 text-[13px] font-medium"
                >
                  <Download size={15} strokeWidth={1.5} />
                  <span>Export My Data (JSON)</span>
                </button>
              </Card>

              <Card className="space-y-3 border-[var(--negative)]/30">
                <SectionHeader
                  title="Delete Account (14-Day Recovery)"
                  subtitle="Revokes all active sharing links immediately. Recoverable for 14 days before permanent purge."
                />
                {!showDeleteConfirm ? (
                  <button
                    type="button"
                    onClick={() => setShowDeleteConfirm(true)}
                    className="touch-target inline-flex items-center gap-2 rounded-[10px] border border-[var(--negative)] px-4 py-2 text-[13px] font-semibold text-[var(--negative)]"
                  >
                    <Trash2 size={15} strokeWidth={1.5} />
                    <span>Request Account Deletion</span>
                  </button>
                ) : (
                  <form onSubmit={handleRequestDeletion} className="space-y-3">
                    <InputField
                      id="del-phrase"
                      label="Type DELETE MY ACCOUNT to confirm"
                      value={deletePhrase}
                      onChange={(e) => setDeletePhrase(e.target.value)}
                      required
                    />
                    <div className="flex gap-2">
                      <button
                        type="submit"
                        className="touch-target rounded-[10px] bg-[var(--negative)] px-4 py-2 text-[13px] font-semibold text-white"
                      >
                        Confirm Deletion
                      </button>
                      <button
                        type="button"
                        onClick={() => setShowDeleteConfirm(false)}
                        className="touch-target rounded-[10px] border border-[var(--border-strong)] px-4 py-2 text-[13px]"
                      >
                        Cancel
                      </button>
                    </div>
                  </form>
                )}
              </Card>
            </div>
          )}
        </main>
      </div>

      {/* Mobile Bottom Navigation (320px+ to <1024px) */}
      <nav
        aria-label="Mobile navigation"
        className="no-print liquid-glass-strong fixed inset-x-0 bottom-0 z-30 flex items-center justify-around border-t border-[var(--border-hairline)] px-1.5 py-1.5 pb-[max(0.375rem,env(safe-area-inset-bottom))] lg:hidden"
      >
        {[
          { id: 'overview', label: 'Home', icon: Home },
          { id: 'location', label: 'Map', icon: MapPin },
          { id: 'journey', label: 'Journey', icon: Compass },
          { id: 'assistant', label: 'Assistant', icon: Bot },
          { id: 'sos', label: 'SOS', icon: Shield, emergency: true },
        ].map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveTab(item.id)}
              className={`touch-target flex flex-col items-center justify-center gap-0.5 rounded-[10px] px-2.5 py-1 text-[11px] font-medium ${
                item.emergency
                  ? 'text-[var(--emergency)]'
                  : active
                  ? 'text-[var(--accent)]'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              <Icon size={18} strokeWidth={1.5} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}
