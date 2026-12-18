import React, { useState } from 'react';
import { KeyRound, Loader2, Shield, ShieldAlert } from 'lucide-react';
import { BrandMark, Card, InputField, SectionHeader, VerifiedBadge } from './ui';
import { apiRequest } from '../lib/api';

export default function StealthAdmin({ firebaseUser, onToast, onExit }) {
  const [passkey, setPasskey] = useState('');
  const [adminToken, setAdminToken] = useState('');
  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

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
        body: { passkey },
      });
      setAdminToken(loginRes.admin_session_token);
      const data = await apiRequest('/api/stealth-admin/overview', {
        token: fbToken,
        headers: { 'X-Admin-Session': loginRes.admin_session_token },
      });
      setOverview(data);
      setPasskey('');
      onToast('Stealth admin session initialized.', 'success');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleModerate = async (uid, action) => {
    const reason = window.prompt(`Enter reason to ${action} account ${uid}:`);
    if (!reason) return;
    try {
      const fbToken = await firebaseUser.getIdToken();
      await apiRequest(`/api/stealth-admin/accounts/${uid}/moderate`, {
        method: 'POST',
        token: fbToken,
        headers: { 'X-Admin-Session': adminToken },
        body: { action, reason },
      });
      const data = await apiRequest('/api/stealth-admin/overview', {
        token: fbToken,
        headers: { 'X-Admin-Session': adminToken },
      });
      setOverview(data);
      onToast(`Account ${action}ed.`, 'success');
    } catch (err) {
      onToast(err.message, 'error');
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-page)] px-4 py-8 sm:px-6">
      <div className="mx-auto max-w-5xl space-y-6">
        <div className="flex items-center justify-between">
          <BrandMark />
          <button
            type="button"
            onClick={onExit}
            className="touch-target rounded-[10px] border border-[var(--border-strong)] px-4 py-2 text-[13px] font-medium"
          >
            Exit Console
          </button>
        </div>

        {!overview ? (
          <Card className="mx-auto max-w-md space-y-4">
            <div className="flex items-center gap-2 text-[var(--accent)]">
              <Shield size={20} strokeWidth={1.5} />
              <h1 className="text-[18px] font-semibold">Stealth Admin Verification</h1>
            </div>
            <p className="text-[13px] text-[var(--text-secondary)]">
              Requires both an authorized Firebase administrator identity and the server-side passkey.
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
        ) : (
          <div className="space-y-5">
            <Card className="space-y-3">
              <SectionHeader
                title="Accounts Moderation"
                subtitle="Private live locations and personal conversations are never exposed here."
              />
              <div className="space-y-2">
                {overview.accounts.map((a) => (
                  <div key={a.uid} className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] bg-[var(--bg-raised)] p-3 text-[13px]">
                    <div>
                      <span className="font-mono text-[12px]">{a.uid}</span> · <span>{a.email}</span>
                      <span className="ml-2 rounded-full bg-[var(--bg-deep)] px-2 py-0.5 text-[11px]">{a.account_status}</span>
                    </div>
                    <div className="flex gap-2">
                      {a.account_status !== 'suspended' ? (
                        <button
                          type="button"
                          onClick={() => handleModerate(a.uid, 'suspend')}
                          className="rounded-[8px] border border-[var(--negative)] px-2.5 py-1 text-[12px] text-[var(--negative)]"
                        >
                          Suspend
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => handleModerate(a.uid, 'restore')}
                          className="rounded-[8px] border border-[var(--positive)] px-2.5 py-1 text-[12px] text-[var(--positive)]"
                        >
                          Restore
                        </button>
                      )}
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
