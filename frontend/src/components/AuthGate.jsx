import React, { useState } from 'react';
import { ArrowLeft, CheckCircle2, KeyRound, Loader2, Mail, Phone, ShieldAlert, User } from 'lucide-react';
import { BrandMark, Card, InputField, formatPhone10 } from './ui';
import {
  auth,
  createUserWithEmailAndPassword,
  GoogleAuthProvider,
  isFirebaseConfigured,
  sendEmailVerification,
  signInWithEmailAndPassword,
  signInWithPopup,
} from '../lib/firebase';
import { apiRequest } from '../lib/api';

export default function AuthGate({
  initialMode = 'register',
  sessionGate,
  gateError = '',
  firebaseUser,
  onRefreshGate,
  onSignOut,
  onBack,
  onEnterDemo,
  onToast,
}) {
  const [mode, setMode] = useState(initialMode); // 'register' | 'login'
  const [accountTier, setAccountTier] = useState('permanent'); // 'permanent' | 'trial_14d'
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [screeningHint, setScreeningHint] = useState(null);
  const [suggestedEmail, setSuggestedEmail] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  // OTP state
  const [otpChallenge, setOtpChallenge] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [otpSentMsg, setOtpSentMsg] = useState('');

  // Profile completion state
  const [fullName, setFullName] = useState(sessionGate?.account?.full_name || '');
  const [dob, setDob] = useState(sessionGate?.account?.date_of_birth || '');
  const [phone, setPhone] = useState(sessionGate?.account?.phone || '+91');
  const [language, setLanguage] = useState(sessionGate?.account?.preferred_language || 'en');
  const [contactName, setContactName] = useState('');
  const [contactRel, setContactRel] = useState('Family');
  const [contactPhone, setContactPhone] = useState('+91');
  const [bloodGroup, setBloodGroup] = useState('');
  const [emergencyNotes, setEmergencyNotes] = useState('');
  const [accessibilityNeeds, setAccessibilityNeeds] = useState('');

  const handleScreenEmail = async (targetEmail) => {
    if (!targetEmail || !targetEmail.includes('@')) return true;
    try {
      const res = await apiRequest('/api/auth/screen-email', {
        method: 'POST',
        body: { email: targetEmail },
      });
      setSuggestedEmail(res.suggested_email || null);
      if (!res.valid) {
        setScreeningHint(res.reason || 'Email failed authenticity check.');
        return false;
      }
      setScreeningHint(res.warnings?.[0] || null);
      return true;
    } catch {
      return true; // graceful fallback if backend unreachable
    }
  };

  const handleEmailAuth = async (e) => {
    e.preventDefault();
    setError('');
    if (!isFirebaseConfigured || !auth) {
      setError('Firebase Authentication is not configured. Use Guest Demo mode to explore without credentials.');
      return;
    }
    setLoading(true);
    try {
      if (mode === 'register') {
        const ok = await handleScreenEmail(email);
        if (!ok) {
          setLoading(false);
          return;
        }
        localStorage.setItem('ws_pending_signup', email.trim().toLowerCase());
        if (accountTier === 'trial_14d') {
          localStorage.setItem('ws_pending_account_tier', 'trial_14d');
        } else {
          localStorage.removeItem('ws_pending_account_tier');
        }
        const cred = await createUserWithEmailAndPassword(auth, email.trim(), password);
        await sendEmailVerification(cred.user).catch(() => {});
        onToast(
          accountTier === 'trial_14d'
            ? '14-day trial account created. Please complete verification.'
            : 'Account created. Please complete verification.',
          'success'
        );
      } else {
        localStorage.removeItem('ws_pending_account_tier');
        await signInWithEmailAndPassword(auth, email.trim(), password);
      }
      await onRefreshGate();
    } catch (err) {
      localStorage.removeItem('ws_pending_account_tier');
      setError(err.message || 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setError('');
    if (!isFirebaseConfigured || !auth) {
      setError('Firebase Authentication is not configured. Use Guest Demo mode.');
      return;
    }
    setLoading(true);
    try {
      if (mode === 'register' && accountTier === 'trial_14d') {
        localStorage.setItem('ws_pending_account_tier', 'trial_14d');
      } else {
        localStorage.removeItem('ws_pending_account_tier');
      }
      const provider = new GoogleAuthProvider();
      await signInWithPopup(auth, provider);
      await onRefreshGate();
    } catch (err) {
      localStorage.removeItem('ws_pending_account_tier');
      setError(err.message || 'Google sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleSendOtp = async () => {
    setError('');
    setLoading(true);
    try {
      const targetEmail = firebaseUser?.email || email;
      const res = await apiRequest('/api/auth/otp/send', {
        method: 'POST',
        body: { email: targetEmail },
      });
      setOtpChallenge(res.challenge_token);
      setOtpSentMsg(res.message);
      onToast(res.message, 'success');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyOtp = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const token = await firebaseUser.getIdToken();
      await apiRequest('/api/auth/otp/verify', {
        method: 'POST',
        token,
        body: {
          email: firebaseUser.email,
          otp: otpCode.trim(),
          challenge_token: otpChallenge,
        },
      });
      onToast('Email verified successfully.', 'success');
      await onRefreshGate();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleCompleteProfile = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const token = await firebaseUser.getIdToken();
      await apiRequest('/api/auth/profile', {
        method: 'PUT',
        token,
        body: {
          full_name: fullName,
          date_of_birth: dob,
          phone,
          preferred_language: language,
          blood_group: bloodGroup || null,
          emergency_notes: emergencyNotes || null,
          accessibility_needs: accessibilityNeeds || null,
          emergency_contact_name: contactName,
          emergency_contact_relationship: contactRel,
          emergency_contact_phone: contactPhone,
        },
      });
      localStorage.removeItem('ws_pending_signup');
      onToast('Safety profile completed. Welcome to WomenSafe AI.', 'success');
      await onRefreshGate();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleRecoverAccount = async () => {
    setError('');
    setLoading(true);
    try {
      const token = await firebaseUser.getIdToken();
      await apiRequest('/api/auth/account/recover', { method: 'POST', token });
      onToast('Account recovered successfully.', 'success');
      await onRefreshGate();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  // Determine which gate stage to show when signed in
  const accountStatus = sessionGate?.account_status;
  const needsEmailVerify = firebaseUser && sessionGate && !sessionGate.email_verified;
  const needsProfile = firebaseUser && sessionGate && sessionGate.email_verified && !sessionGate.profile_completed;

  return (
    <div className="min-h-screen bg-[var(--bg-page)] px-4 py-8 sm:px-6">
      <div className="mx-auto max-w-lg space-y-6">
        <div className="flex items-center justify-between">
          <button
            type="button"
            onClick={onBack}
            className="touch-target inline-flex items-center gap-1.5 text-[13px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
          >
            <ArrowLeft size={16} strokeWidth={1.5} />
            <span>Back</span>
          </button>
          <BrandMark compact />
        </div>

        {/* Unavailable / Expired / Suspended Account */}
        {firebaseUser && !sessionGate && gateError && (
          <Card className="space-y-4">
            <div className="flex items-center gap-2 text-[var(--negative)]">
              <ShieldAlert size={20} strokeWidth={1.5} />
              <h1 className="text-[18px] font-semibold">Account Unavailable</h1>
            </div>
            <p className="text-[13px] text-[var(--text-secondary)]">{gateError}</p>
            <button
              type="button"
              onClick={onSignOut}
              className="touch-target w-full rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-raised)] px-4 py-2.5 text-[14px] font-semibold"
            >
              Sign Out
            </button>
          </Card>
        )}

        {/* Trial Status Banner during onboarding */}
        {firebaseUser && sessionGate?.account_tier === 'trial_14d' && accountStatus === 'active' && (
          <div className="rounded-[12px] border border-[var(--warning)]/35 bg-[var(--warning-soft)] px-4 py-3 text-[12px] text-[var(--text-primary)]">
            <strong>14-Day Trial Account:</strong>{' '}
            {sessionGate.trial_days_remaining ?? 14} day(s) remaining. You can upgrade to a full account anytime from Dashboard Settings.
          </div>
        )}

        {/* Account pending deletion recovery */}
        {firebaseUser && accountStatus === 'pending_deletion' && (
          <Card className="space-y-4">
            <div className="flex items-center gap-2 text-[var(--warning)]">
              <ShieldAlert size={20} strokeWidth={1.5} />
              <h1 className="text-[18px] font-semibold">Account Scheduled for Deletion</h1>
            </div>
            <p className="text-[13px] text-[var(--text-secondary)]">
              Your account is in the 14-day recovery window. You can restore it now or wait until{' '}
              <span className="font-mono">
                {new Date(sessionGate.account?.deletion_scheduled_for).toLocaleDateString()}
              </span>.
            </p>
            {error && <p role="alert" className="text-[13px] text-[var(--negative)]">{error}</p>}
            <button
              type="button"
              onClick={handleRecoverAccount}
              disabled={loading}
              className="touch-target w-full rounded-[10px] bg-[var(--accent)] px-4 py-2.5 text-[14px] font-semibold text-[var(--accent-fg)]"
            >
              {loading ? 'Restoring...' : 'Recover My Account'}
            </button>
          </Card>
        )}

        {/* Stage 2: Email Verification Gate */}
        {needsEmailVerify && accountStatus === 'active' && (
          <Card className="space-y-4">
            <h1 className="text-[20px] font-semibold">Verify your email address</h1>
            <p className="text-[13px] text-[var(--text-secondary)]">
              Registered accounts must verify <span className="font-mono">{firebaseUser.email}</span>{' '}
              before accessing the safety dashboard.
            </p>
            {otpSentMsg && (
              <p className="rounded-[10px] bg-[var(--accent-soft)] p-3 text-[13px] text-[var(--text-primary)]">
                {otpSentMsg}
              </p>
            )}
            {error && <p role="alert" className="text-[13px] text-[var(--negative)]">{error}</p>}

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={handleSendOtp}
                disabled={loading}
                className="touch-target rounded-[10px] bg-[var(--accent)] px-4 py-2 text-[13px] font-semibold text-[var(--accent-fg)]"
              >
                {loading ? 'Sending...' : 'Send 6-Digit OTP'}
              </button>
              <button
                type="button"
                onClick={onRefreshGate}
                className="touch-target rounded-[10px] border border-[var(--border-strong)] px-4 py-2 text-[13px] font-medium"
              >
                I verified via link
              </button>
            </div>

            {otpChallenge && (
              <form onSubmit={handleVerifyOtp} className="space-y-3 border-t border-[var(--border-hairline)] pt-4">
                <InputField
                  id="otp-input"
                  label="6-Digit Verification Code"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  placeholder="000000"
                  maxLength={6}
                  className="font-mono"
                  icon={KeyRound}
                  required
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="touch-target w-full rounded-[10px] bg-[var(--positive)] px-4 py-2.5 text-[14px] font-semibold text-white"
                >
                  {loading ? 'Verifying...' : 'Verify Code'}
                </button>
              </form>
            )}
          </Card>
        )}

        {/* Stage 3: Required Safety Profile Completion */}
        {needsProfile && accountStatus === 'active' && (
          <Card className="space-y-4">
            <div>
              <h1 className="text-[20px] font-semibold">Complete your safety profile</h1>
              <p className="mt-1 text-[13px] text-[var(--text-secondary)]">
                Required before unlocking SOS, Safe Journey, and Trusted Contacts. Sensitive details remain optional.
              </p>
            </div>

            <form onSubmit={handleCompleteProfile} className="space-y-3.5">
              <InputField
                id="prof-name"
                label="Full Name"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                icon={User}
                required
              />
              <div className="grid gap-3 sm:grid-cols-2">
                <InputField
                  id="prof-dob"
                  label="Date of Birth"
                  type="date"
                  value={dob}
                  onChange={(e) => setDob(e.target.value)}
                  required
                />
                <InputField
                  id="prof-phone"
                  label="Phone (with country code)"
                  value={phone}
                  onChange={(e) => setPhone(formatPhone10(e.target.value))}
                  placeholder="+919876543210"
                  type="tel"
                  inputMode="numeric"
                  maxLength={13}
                  icon={Phone}
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <label htmlFor="prof-lang" className="text-[13px] font-medium">
                  Preferred Language
                </label>
                <select
                  id="prof-lang"
                  value={language}
                  onChange={(e) => setLanguage(e.target.value)}
                  className="touch-target rounded-[10px] border border-[var(--border-strong)] bg-[var(--input-bg)] px-3 text-[14px]"
                >
                  <option value="en">English</option>
                  <option value="hi">Hindi</option>
                  <option value="bn">Bengali</option>
                  <option value="ta">Tamil</option>
                  <option value="te">Telugu</option>
                  <option value="mr">Marathi</option>
                </select>
              </div>

              <div className="border-t border-[var(--border-hairline)] pt-3">
                <p className="mb-2 text-[13px] font-semibold">Primary Emergency Contact</p>
                <div className="grid gap-3 sm:grid-cols-2">
                  <InputField
                    id="ec-name"
                    label="Contact Name"
                    value={contactName}
                    onChange={(e) => setContactName(e.target.value)}
                    required
                  />
                  <InputField
                    id="ec-rel"
                    label="Relationship"
                    value={contactRel}
                    onChange={(e) => setContactRel(e.target.value)}
                    required
                  />
                </div>
                <InputField
                  id="ec-phone"
                  label="Contact Phone"
                  value={contactPhone}
                  onChange={(e) => setContactPhone(formatPhone10(e.target.value))}
                  placeholder="+919876543210"
                  type="tel"
                  inputMode="numeric"
                  maxLength={13}
                  className="mt-3"
                  required
                />
              </div>

              <div className="border-t border-[var(--border-hairline)] pt-3 space-y-3">
                <p className="text-[12px] text-[var(--text-muted)]">
                  Optional Personal Safety Passport fields (never mandatory)
                </p>
                <div className="grid gap-3 sm:grid-cols-2">
                  <InputField
                    id="prof-blood"
                    label="Blood Group (Optional)"
                    value={bloodGroup}
                    onChange={(e) => setBloodGroup(e.target.value)}
                    placeholder="e.g., O+"
                  />
                  <InputField
                    id="prof-access"
                    label="Accessibility Needs (Optional)"
                    value={accessibilityNeeds}
                    onChange={(e) => setAccessibilityNeeds(e.target.value)}
                  />
                </div>
                <InputField
                  id="prof-notes"
                  label="Relevant Emergency Info (Optional)"
                  value={emergencyNotes}
                  onChange={(e) => setEmergencyNotes(e.target.value)}
                  placeholder="Allergies or medical notes"
                />
              </div>

              {error && <p role="alert" className="text-[13px] text-[var(--negative)]">{error}</p>}

              <button
                type="submit"
                disabled={loading}
                className="touch-target flex w-full items-center justify-center gap-2 rounded-[10px] bg-[var(--accent)] px-4 py-3 text-[14px] font-semibold text-[var(--accent-fg)]"
              >
                {loading && <Loader2 size={16} className="ws-spinner" />}
                <span>Complete Profile &amp; Enter Dashboard</span>
              </button>
            </form>
          </Card>
        )}

        {/* Stage 1: Sign In / Register */}
        {!firebaseUser && (
          <Card className="space-y-5">
            <div className="flex gap-2 rounded-[10px] bg-[var(--bg-raised)] p-1">
              <button
                type="button"
                onClick={() => { setMode('register'); setError(''); }}
                className={`touch-target flex-1 rounded-[8px] text-[13px] font-semibold ${
                  mode === 'register'
                    ? 'bg-[var(--bg-card)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]'
                    : 'text-[var(--text-secondary)]'
                }`}
              >
                Create Account
              </button>
              <button
                type="button"
                onClick={() => { setMode('login'); setError(''); }}
                className={`touch-target flex-1 rounded-[8px] text-[13px] font-semibold ${
                  mode === 'login'
                    ? 'bg-[var(--bg-card)] text-[var(--text-primary)] shadow-[var(--shadow-sm)]'
                    : 'text-[var(--text-secondary)]'
                }`}
              >
                Sign In
              </button>
            </div>

            {!isFirebaseConfigured && (
              <div className="rounded-[10px] border border-[var(--warning)]/30 bg-[var(--warning-soft)] p-3 text-[12px] text-[var(--text-primary)]">
                Firebase credentials are not configured in this environment. You can still explore all UI and safety workflows in{' '}
                <button type="button" onClick={onEnterDemo} className="font-semibold underline">
                  Guest Demo Mode
                </button>.
              </div>
            )}

            <form onSubmit={handleEmailAuth} className="space-y-3.5">
              <InputField
                id="auth-email"
                label="Email Address"
                type="email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  setScreeningHint(null);
                  setSuggestedEmail(null);
                }}
                onBlur={() => mode === 'register' && handleScreenEmail(email)}
                icon={Mail}
                required
              />
              {screeningHint && (
                <div className="rounded-[10px] bg-[var(--warning-soft)] p-2.5 text-[12px] text-[var(--text-primary)]">
                  <span>{screeningHint} </span>
                  {suggestedEmail && (
                    <button
                      type="button"
                      onClick={() => {
                        setEmail(suggestedEmail);
                        setSuggestedEmail(null);
                        setScreeningHint(null);
                      }}
                      className="font-semibold text-[var(--accent)] underline"
                    >
                      Use {suggestedEmail}
                    </button>
                  )}
                </div>
              )}

              <InputField
                id="auth-pass"
                label="Password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                minLength={8}
                required
              />

              {mode === 'register' && (
                <div className="space-y-1.5">
                  <span className="block text-[13px] font-medium text-[var(--text-primary)]">
                    Account Duration
                  </span>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => setAccountTier('permanent')}
                      className={`touch-target rounded-[10px] border px-3 py-2 text-left text-[12px] ${
                        accountTier === 'permanent'
                          ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)]'
                          : 'border-[var(--border-strong)] bg-[var(--bg-raised)] text-[var(--text-secondary)]'
                      }`}
                    >
                      <span className="block font-semibold">Full Account</span>
                      <span className="block text-[11px] opacity-80">Permanent access</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setAccountTier('trial_14d')}
                      className={`touch-target rounded-[10px] border px-3 py-2 text-left text-[12px] ${
                        accountTier === 'trial_14d'
                          ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)]'
                          : 'border-[var(--border-strong)] bg-[var(--bg-raised)] text-[var(--text-secondary)]'
                      }`}
                    >
                      <span className="block font-semibold">14-Day Trial</span>
                      <span className="block text-[11px] opacity-80">Auto-expires &amp; scrubs</span>
                    </button>
                  </div>
                </div>
              )}

              {error && <p role="alert" className="text-[13px] text-[var(--negative)]">{error}</p>}

              <button
                type="submit"
                disabled={loading}
                className="touch-target flex w-full items-center justify-center gap-2 rounded-[10px] bg-[var(--accent)] px-4 py-2.5 text-[14px] font-semibold text-[var(--accent-fg)]"
              >
                {loading && <Loader2 size={16} className="ws-spinner" />}
                <span>{mode === 'register' ? 'Register & Verify Email' : 'Sign In'}</span>
              </button>
            </form>

            <div className="relative flex items-center justify-center">
              <span className="h-px w-full bg-[var(--border-hairline)]" />
              <span className="bg-[var(--bg-card)] px-3 text-[12px] text-[var(--text-muted)]">or</span>
              <span className="h-px w-full bg-[var(--border-hairline)]" />
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2">
              <button
                type="button"
                onClick={handleGoogleSignIn}
                disabled={loading}
                className="touch-target flex items-center justify-center gap-2 rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-raised)] px-3 py-2.5 text-[13px] font-medium"
              >
                <CheckCircle2 size={15} strokeWidth={1.5} className="text-[var(--positive)]" />
                <span>Continue with Google</span>
              </button>
              <button
                type="button"
                onClick={onEnterDemo}
                className="touch-target rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-card)] px-3 py-2.5 text-[13px] font-medium"
              >
                Explore Guest Demo
              </button>
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
