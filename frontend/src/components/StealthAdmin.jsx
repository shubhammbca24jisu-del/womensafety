import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, Loader2, LogOut, Mail, QrCode, Shield, ShieldAlert } from 'lucide-react';
import { QRCodeSVG } from 'qrcode.react';
import { BrandMark, Card, InputField, SectionHeader, VerifiedBadge } from './ui';
import { apiRequest } from '../lib/api';
import {
  auth,
  GoogleAuthProvider,
  isFirebaseConfigured,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
} from '../lib/firebase';

export default function StealthAdmin({ firebaseUser, onToast, onExit }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [passkey, setPasskey] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [totpSetup, setTotpSetup] = useState(null);
  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const loadOverview = useCallback(async (userObj) => {
    const fbToken = await userObj.getIdToken();
    return apiRequest('/api/stealth-admin/overview', {
      token: fbToken,
      credentials: 'include',
    });
  }, []);

  // Resume active HttpOnly cookie session if still valid
  useEffect(() => {
    let active = true;
    if (!firebaseUser) {
      setOverview(null);
      setTotpSetup(null);
      return undefined;
    }
    (async () => {
      try {
        const data = await loadOverview(firebaseUser);
        if (active) setOverview(data);
      } catch {
        // No active admin cookie session yet; verification form stays visible
      }
    })();
    return () => {
      active = false;
    };
  }, [firebaseUser, loadOverview]);

  const handleIdentityEmailSignIn = async (e) => {
    e.preventDefault();
    setError('');
    if (!isFirebaseConfigured || !auth) {
      setError('Firebase Authentication is not configured in this environment.');
      return;
    }
    setLoading(true);
    try {
      await signInWithEmailAndPassword(auth, email.trim(), password);
      setPassword('');
    } catch (err) {
      setError(err.message || 'Administrator sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleIdentityGoogleSignIn = async () => {
    setError('');
    if (!isFirebaseConfigured || !auth) {
      setError('Firebase Authentication is not configured in this environment.');
      return;
    }
    setLoading(true);
    try {
      await signInWithPopup(auth, new GoogleAuthProvider());
    } catch (err) {
      setError(err.message || 'Google administrator sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleAdminLogin = async (e) => {
    e.preventDefault();
    setError('');
    if (!firebaseUser) {
      setError('Sign in with your authorized Firebase administrator account first.');
      return;
    }
    setLoading(true);
    try {
      const fbToken = await firebaseUser.getIdToken();
      const loginRes = await apiRequest('/api/stealth-admin/session', {
        method: 'POST',
        token: fbToken,
        credentials: 'include',
        body: {
          passkey,
          totp_code: totpCode.trim() || null,
        },
      });
      if (loginRes.status === 'totp_setup_required') {
        setTotpSetup(loginRes);
        setPasskey('');
        setTotpCode('');
        onToast('Scan the QR code in your authenticator app to finish 2FA enrollment.', 'info');
        return;
      }
      const data = await loadOverview(firebaseUser);
      setOverview(data);
      setPasskey('');
      setTotpCode('');
      onToast('Stealth admin session initialized.', 'success');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleConfirmTotpSetup = async (e) => {
    e.preventDefault();
    setError('');
    if (!firebaseUser || !totpSetup) return;
    setLoading(true);
    try {
      const fbToken = await firebaseUser.getIdToken();
      await apiRequest('/api/stealth-admin/totp/confirm', {
        method: 'POST',
        token: fbToken,
        credentials: 'include',
        body: {
          setup_token: totpSetup.setup_token,
          totp_code: totpCode.trim(),
        },
      });
      const data = await loadOverview(firebaseUser);
      setOverview(data);
      setTotpSetup(null);
      setTotpCode('');
      onToast('TOTP 2FA enrolled and admin session opened.', 'success');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleLogoutAdmin = async (alsoSignOutIdentity = false) => {
    try {
      if (firebaseUser) {
        const fbToken = await firebaseUser.getIdToken();
        await apiRequest('/api/stealth-admin/logout', {
          method: 'POST',
          token: fbToken,
          credentials: 'include',
        });
      }
    } catch {
      // Clear local state regardless
    }
    setOverview(null);
    setTotpSetup(null);
    setPasskey('');
    setTotpCode('');
    if (alsoSignOutIdentity && auth) {
      await signOut(auth);
    }
    onToast('Admin session locked.', 'info');
  };

  const handleModerate = async (uid, action) => {
    const reason = window.prompt(`Enter reason to ${action} account ${uid}:`);
    if (!reason) return;
    try {
      const fbToken = await firebaseUser.getIdToken();
      await apiRequest(`/api/stealth-admin/accounts/${uid}/moderate`, {
        method: 'POST',
        token: fbToken,
        credentials: 'include',
        body: { action, reason },
      });
      const data = await loadOverview(firebaseUser);
      setOverview(data);
      onToast(`Account ${action}ed.`, 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-page)] px-4 py-8 sm:px-6">
      <div className="mx-auto max-w-5xl space-y-6">
        <div className="flex items-center justify-between gap-2">
          <BrandMark />
          <div className="flex items-center gap-2">
            {overview && (
              <button
                type="button"
                onClick={() => handleLogoutAdmin(false)}
                className="touch-target inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--negative)]/40 px-3.5 py-2 text-[13px] font-medium text-[var(--negative)]"
              >
                <LogOut size={15} strokeWidth={1.5} />
                <span>Lock Session</span>
              </button>
            )}
            <button
              type="button"
              onClick={onExit}
              className="touch-target rounded-[10px] border border-[var(--border-strong)] px-4 py-2 text-[13px] font-medium"
            >
              Exit Console
            </button>
          </div>
        </div>

        {/* Step 1: Inline Firebase Administrator Identity Sign-In */}
        {!firebaseUser && (
          <Card className="mx-auto max-w-md space-y-4">
            <div className="flex items-center gap-2 text-[var(--accent)]">
              <Shield size={20} strokeWidth={1.5} />
              <h1 className="text-[18px] font-semibold">Administrator Sign-In</h1>
            </div>
            <p className="text-[13px] text-[var(--text-secondary)]">
              Sign in with your allowlisted administrator identity before passkey and TOTP 2FA verification.
            </p>
            <form onSubmit={handleIdentityEmailSignIn} className="space-y-3.5">
              <InputField
                id="adm-email"
                label="Administrator Email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                icon={Mail}
                required
              />
              <InputField
                id="adm-id-pass"
                label="Account Password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              {error && <p role="alert" className="text-[13px] text-[var(--negative)]">{error}</p>}
              <button
                type="submit"
                disabled={loading}
                className="touch-target flex w-full items-center justify-center gap-2 rounded-[10px] bg-[var(--accent)] px-4 py-2.5 text-[14px] font-semibold text-[var(--accent-fg)]"
              >
                {loading && <Loader2 size={16} className="ws-spinner" />}
                <span>Continue with Email</span>
              </button>
            </form>
            <button
              type="button"
              onClick={handleIdentityGoogleSignIn}
              disabled={loading}
              className="touch-target flex w-full items-center justify-center gap-2 rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-raised)] px-3 py-2.5 text-[13px] font-medium"
            >
              <CheckCircle2 size={15} strokeWidth={1.5} className="text-[var(--positive)]" />
              <span>Continue with Google</span>
            </button>
          </Card>
        )}

        {/* Step 2b: First-Time TOTP Authenticator QR Enrollment */}
        {firebaseUser && !overview && totpSetup && (
          <Card className="mx-auto max-w-md space-y-4">
            <div className="flex items-center gap-2 text-[var(--accent)]">
              <QrCode size={20} strokeWidth={1.5} />
              <h1 className="text-[18px] font-semibold">Set Up Authenticator 2FA</h1>
            </div>
            <p className="text-[13px] text-[var(--text-secondary)]">
              Scan this QR code in your authenticator app (Google Authenticator, Authy, 1Password), then enter the 6-digit code to finish enrollment.
            </p>
            <div className="flex justify-center rounded-[12px] bg-white p-4">
              <QRCodeSVG value={totpSetup.otpauth_uri} size={180} />
            </div>
            <div className="rounded-[10px] bg-[var(--bg-raised)] p-3 text-[12px]">
              <p className="text-[var(--text-muted)]">Manual setup key:</p>
              <p className="mt-1 break-all font-mono font-semibold text-[var(--text-primary)]">
                {totpSetup.manual_secret}
              </p>
            </div>
            <form onSubmit={handleConfirmTotpSetup} className="space-y-3.5">
              <InputField
                id="adm-totp-enroll"
                label="6-Digit Authenticator Code"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="000000"
                inputMode="numeric"
                maxLength={6}
                className="font-mono"
                icon={KeyRound}
                required
              />
              {error && <p role="alert" className="text-[13px] text-[var(--negative)]">{error}</p>}
              <div className="flex gap-2">
                <button
                  type="submit"
                  disabled={loading}
                  className="touch-target flex flex-1 items-center justify-center gap-2 rounded-[10px] bg-[var(--accent)] px-4 py-2.5 text-[14px] font-semibold text-[var(--accent-fg)]"
                >
                  {loading && <Loader2 size={16} className="ws-spinner" />}
                  <span>Verify &amp; Activate 2FA</span>
                </button>
                <button
                  type="button"
                  onClick={() => { setTotpSetup(null); setError(''); }}
                  className="touch-target rounded-[10px] border border-[var(--border-strong)] px-3.5 py-2 text-[13px]"
                >
                  Back
                </button>
              </div>
            </form>
          </Card>
        )}

        {/* Step 2: Passkey + TOTP 2FA Verification */}
        {firebaseUser && !overview && !totpSetup && (
          <Card className="mx-auto max-w-md space-y-4">
            <div className="flex items-center gap-2 text-[var(--accent)]">
              <Shield size={20} strokeWidth={1.5} />
              <h1 className="text-[18px] font-semibold">Stealth Admin Verification</h1>
            </div>
            <div className="flex items-center justify-between gap-2 rounded-[10px] bg-[var(--bg-raised)] px-3 py-2 text-[12px]">
              <span className="truncate font-mono">{firebaseUser.email || firebaseUser.uid}</span>
              <button
                type="button"
                onClick={() => handleLogoutAdmin(true)}
                className="shrink-0 font-medium text-[var(--accent)] underline"
              >
                Switch
              </button>
            </div>
            <p className="text-[13px] text-[var(--text-secondary)]">
              Requires an authorized Firebase identity, salted server passkey, and 6-digit authenticator code.
            </p>
            <form onSubmit={handleAdminLogin} className="space-y-3.5">
              <InputField
                id="adm-pass"
                label="Administrator Passkey"
                type="password"
                value={passkey}
                onChange={(e) => setPasskey(e.target.value)}
                icon={KeyRound}
                required
              />
              <InputField
                id="adm-totp"
                label="6-Digit Authenticator Code (TOTP)"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                placeholder="000000"
                hint="Leave blank only during first-time 2FA QR enrollment."
                inputMode="numeric"
                maxLength={6}
                className="font-mono"
              />
              {error && <p role="alert" className="text-[13px] text-[var(--negative)]">{error}</p>}
              <button
                type="submit"
                disabled={loading}
                className="touch-target flex w-full items-center justify-center gap-2 rounded-[10px] bg-[var(--accent)] px-4 py-2.5 text-[14px] font-semibold text-[var(--accent-fg)]"
              >
                {loading && <Loader2 size={16} className="ws-spinner" />}
                <span>Verify &amp; Open Console</span>
              </button>
            </form>
          </Card>
        )}

        {/* Step 3: Active Admin Console */}
        {overview && (
          <div className="space-y-5">
            <Card className="space-y-3">
              <SectionHeader
                title="Accounts Moderation"
                subtitle="Private live locations and personal conversations are never exposed here."
              />
              <div className="space-y-2">
                {overview.accounts.map((a) => (
                  <div key={a.uid} className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] bg-[var(--bg-raised)] p-3 text-[13px]">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[12px]">{a.uid}</span> · <span>{a.email}</span>
                      <span className="rounded-full bg-[var(--bg-deep)] px-2 py-0.5 text-[11px]">{a.account_status}</span>
                      {a.account_tier === 'trial_14d' && (
                        <span className="rounded-full bg-[var(--warning-soft)] px-2 py-0.5 text-[11px] text-[var(--warning)]">
                          14d trial{a.trial_expires_at ? ` · exp ${new Date(a.trial_expires_at).toLocaleDateString()}` : ''}
                        </span>
                      )}
                    </div>
                    <div className="flex gap-2">
                      {a.account_status !== 'suspended' && a.account_status !== 'expired' && a.account_status !== 'purged' ? (
                        <button
                          type="button"
                          onClick={() => handleModerate(a.uid, 'suspend')}
                          className="rounded-[8px] border border-[var(--negative)] px-2.5 py-1 text-[12px] text-[var(--negative)]"
                        >
                          Suspend
                        </button>
                      ) : a.account_status === 'suspended' ? (
                        <button
                          type="button"
                          onClick={() => handleModerate(a.uid, 'restore')}
                          className="rounded-[8px] border border-[var(--positive)] px-2.5 py-1 text-[12px] text-[var(--positive)]"
                        >
                          Restore
                        </button>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            </Card>

            <Card className="space-y-3">
              <SectionHeader title="Verified Support Services" />
              <div className="space-y-2">
                {overview.services.map((s) => (
                  <div key={s.id} className="flex items-center justify-between rounded-[10px] bg-[var(--bg-raised)] p-3 text-[13px]">
                    <span>{s.name} ({s.category})</span>
                    <VerifiedBadge label={s.verification_status} />
                  </div>
                ))}
              </div>
            </Card>

            <Card className="space-y-3">
              <SectionHeader title="Security Audit Logs" />
              <div className="max-h-64 space-y-1.5 overflow-y-auto font-mono text-[11px]">
                {overview.audit_logs.map((log) => (
                  <div key={log.id} className="flex items-center justify-between rounded bg-[var(--bg-raised)] px-3 py-1.5">
                    <span>
                      <ShieldAlert size={12} className="mr-1.5 inline" />
                      {log.action} → {log.target_type}:{log.target_id}
                    </span>
                    <span className="text-[var(--text-muted)]">{new Date(log.created_at).toLocaleString()}</span>
                  </div>
                ))}
              </div>
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}
