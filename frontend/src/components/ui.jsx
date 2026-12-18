import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Info,
  Loader2,
  MapPin,
  PhoneCall,
  Shield,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  X,
} from 'lucide-react';

export function Card({ children, className = '', padding = 'p-4 sm:p-5', ...props }) {
  return (
    <section
      className={`print-card liquid-glass rounded-[16px] border border-[var(--border-hairline)] ${padding} ${className}`}
      {...props}
    >
      {children}
    </section>
  );
}

export function SectionHeader({ title, subtitle, action, className = '' }) {
  return (
    <div className={`flex flex-wrap items-start justify-between gap-3 ${className}`}>
      <div>
        <h2 className="text-[16px] font-semibold text-[var(--text-primary)]">{title}</h2>
        {subtitle && (
          <p className="mt-0.5 text-[13px] text-[var(--text-secondary)]">{subtitle}</p>
        )}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

// Keeps "+91" prefix and allows at most 10 digits after it.
export function formatPhone10(value, prefix = '+91') {
  const raw = String(value || '');
  let digits = raw.replace(/\D/g, '');
  const prefixDigits = prefix.replace(/\D/g, '');
  if (raw.trim().startsWith('+') || digits.length > 10) {
    if (digits.startsWith(prefixDigits)) digits = digits.slice(prefixDigits.length);
  }
  return prefix + digits.slice(0, 10);
}

export function InputField({
  id,
  label,
  error,
  hint,
  icon: Icon,
  className = '',
  required = false,
  ...props
}) {
  return (
    <div className={`flex flex-col gap-1.5 ${className}`}>
      {label && (
        <label
          htmlFor={id}
          className="text-[13px] font-medium text-[var(--text-primary)]"
        >
          {label}
          {required && <span className="ml-1 text-[var(--negative)]">*</span>}
        </label>
      )}
      <div className="relative flex items-center">
        {Icon && (
          <Icon
            size={16}
            strokeWidth={1.5}
            className="pointer-events-none absolute left-3 text-[var(--text-muted)]"
            aria-hidden="true"
          />
        )}
        <input
          id={id}
          aria-invalid={Boolean(error)}
          aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
          className={`touch-target w-full rounded-[10px] border bg-[var(--input-bg)] px-3.5 py-2 text-[14px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] ${
            Icon ? 'pl-9' : ''
          } ${
            error
              ? 'border-[var(--negative)]'
              : 'border-[var(--border-strong)] focus:border-[var(--accent)]'
          }`}
          {...props}
        />
      </div>
      {error && (
        <p id={`${id}-error`} role="alert" className="text-[12px] text-[var(--negative)]">
          {error}
        </p>
      )}
      {!error && hint && (
        <p id={`${id}-hint`} className="text-[12px] text-[var(--text-muted)]">
          {hint}
        </p>
      )}
    </div>
  );
}

export function UserAvatar({ name = 'User', photoUrl = null, size = 'md' }) {
  const initials = name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('') || 'U';

  const dim =
    size === 'sm' ? 'h-8 w-8 text-[12px]' : size === 'lg' ? 'h-12 w-12 text-[15px]' : 'h-10 w-10 text-[13px]';

  if (photoUrl) {
    return (
      <img
        src={photoUrl}
        alt={name}
        className={`${dim} rounded-full border border-[var(--border-hairline)] object-cover`}
      />
    );
  }

  return (
    <div
      aria-label={name}
      className={`${dim} flex items-center justify-center rounded-full border border-[var(--border-hairline)] bg-[var(--accent-soft)] font-semibold text-[var(--accent)]`}
    >
      {initials}
    </div>
  );
}

export function ToastHost({ toasts = [], onDismiss }) {
  if (!toasts.length) return null;
  return (
    <div
      aria-live="polite"
      className="pointer-events-none fixed right-4 bottom-20 z-50 flex w-[calc(100%-2rem)] max-w-sm flex-col gap-2 sm:bottom-5"
    >
      {toasts.map((t) => {
        const tone =
          t.type === 'error'
            ? 'border-[var(--negative)] bg-[var(--bg-card)] text-[var(--negative)]'
            : t.type === 'warning'
            ? 'border-[var(--warning)] bg-[var(--bg-card)] text-[var(--warning)]'
            : 'border-[var(--positive)] bg-[var(--bg-card)] text-[var(--positive)]';
        const Icon =
          t.type === 'error'
            ? AlertTriangle
            : t.type === 'warning'
            ? Info
            : CheckCircle2;
        return (
          <div
            key={t.id}
            role="status"
            className={`ws-panel-enter pointer-events-auto liquid-glass-strong flex items-start gap-2.5 rounded-[14px] border p-3.5 shadow-[var(--shadow-float)] ${tone}`}
          >
            <Icon size={18} strokeWidth={1.5} className="mt-0.5 shrink-0" />
            <p className="flex-1 text-[13px] font-medium text-[var(--text-primary)]">{t.message}</p>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              aria-label="Dismiss notification"
              className="rounded p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              <X size={15} strokeWidth={1.5} />
            </button>
          </div>
        );
      })}
    </div>
  );
}

export function BrandMark({ compact = false }) {
  return (
    <div className="flex items-center gap-2.5">
      <div className="flex h-9 w-9 items-center justify-center rounded-[10px] bg-[var(--accent)] text-[var(--accent-fg)]">
        <Shield size={18} strokeWidth={1.5} aria-hidden="true" />
      </div>
      {!compact && (
        <div className="leading-tight">
          <span className="block text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">
            WomenSafe <span className="text-[var(--accent)]">AI</span>
          </span>
          <span className="block text-[11px] text-[var(--text-muted)]">
            Privacy-First Companion
          </span>
        </div>
      )}
    </div>
  );
}

export function EmergencyButton({
  onTrigger,
  loading = false,
  countdownSeconds = 4,
  size = 'lg',
  label = 'SOS Emergency',
}) {
  const [armedSeconds, setArmedSeconds] = useState(null);
  const timerRef = useRef(null);

  useEffect(() => {
    if (armedSeconds === null) return undefined;
    if (armedSeconds <= 0) {
      setArmedSeconds(null);
      onTrigger();
      return undefined;
    }
    timerRef.current = setTimeout(() => {
      setArmedSeconds((prev) => (prev !== null ? prev - 1 : null));
    }, 1000);
    return () => clearTimeout(timerRef.current);
  }, [armedSeconds, onTrigger]);

  const handlePress = () => {
    if (loading) return;
    if (armedSeconds !== null) {
      // Second tap immediately confirms SOS without waiting for countdown
      clearTimeout(timerRef.current);
      setArmedSeconds(null);
      onTrigger();
      return;
    }
    setArmedSeconds(countdownSeconds);
  };

  const handleCancel = (e) => {
    e.stopPropagation();
    clearTimeout(timerRef.current);
    setArmedSeconds(null);
  };

  if (size === 'compact') {
    return (
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          onClick={handlePress}
          disabled={loading}
          aria-label="Activate SOS Emergency Alert"
          className="touch-target flex items-center gap-1.5 rounded-[10px] bg-[var(--emergency)] px-3.5 py-2 text-[13px] font-semibold text-white hover:opacity-95 disabled:opacity-60"
        >
          {loading ? (
            <Loader2 size={16} strokeWidth={1.5} className="ws-spinner" />
          ) : (
            <ShieldAlert size={16} strokeWidth={1.5} />
          )}
          <span className="tabular">
            {armedSeconds !== null ? `Sending (${armedSeconds}s) — Tap Now` : 'SOS'}
          </span>
        </button>
        {armedSeconds !== null && (
          <button
            type="button"
            onClick={handleCancel}
            className="touch-target rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-card)] px-2.5 py-2 text-[12px] font-medium text-[var(--text-primary)]"
          >
            Cancel
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-2.5">
      <button
        type="button"
        onClick={handlePress}
        disabled={loading}
        aria-label={
          armedSeconds !== null
            ? `SOS armed, sending in ${armedSeconds} seconds. Press again to send immediately.`
            : label
        }
        className="touch-target flex w-full items-center justify-center gap-3 rounded-[14px] bg-[var(--emergency)] px-6 py-4 text-[16px] font-semibold text-white shadow-[var(--shadow-sm)] hover:opacity-95 disabled:opacity-60"
      >
        {loading ? (
          <Loader2 size={22} strokeWidth={1.5} className="ws-spinner" />
        ) : (
          <ShieldAlert size={22} strokeWidth={1.5} />
        )}
        <span className="tabular">
          {loading
            ? 'Sending SOS Alert...'
            : armedSeconds !== null
            ? `Sending in ${armedSeconds}s — Tap to Send Immediately`
            : label}
        </span>
      </button>

      {armedSeconds !== null && (
        <button
          type="button"
          onClick={handleCancel}
          className="touch-target w-full rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-raised)] px-4 py-2.5 text-[13px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-deep)]"
        >
          Cancel SOS Activation
        </button>
      )}
    </div>
  );
}

export function SafetyStatusIndicator({ status = 'safe' }) {
  const map = {
    safe: {
      label: 'Safe',
      tone: 'bg-[var(--positive-soft)] text-[var(--positive)] border-[var(--positive)]/25',
      Icon: ShieldCheck,
    },
    check_in_due: {
      label: 'Check-in Due',
      tone: 'bg-[var(--warning-soft)] text-[var(--warning)] border-[var(--warning)]/30',
      Icon: Clock,
    },
    assistance_requested: {
      label: 'Assistance Requested',
      tone: 'bg-[var(--warning-soft)] text-[var(--warning)] border-[var(--warning)]/30',
      Icon: PhoneCall,
    },
    emergency_active: {
      label: 'Emergency Active',
      tone: 'bg-[var(--negative-soft)] text-[var(--emergency)] border-[var(--emergency)]/35',
      Icon: ShieldAlert,
    },
  };

  const cfg = map[status] || map.safe;
  const Icon = cfg.Icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[12px] font-medium ${cfg.tone}`}
    >
      <Icon size={14} strokeWidth={1.5} aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}

export function LocationStatus({ sharing = false, lastUpdated = null, expiresAt = null }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] px-3.5 py-2.5">
      <div className="flex min-w-0 items-center gap-2.5">
        <MapPin
          size={17}
          strokeWidth={1.5}
          className={`shrink-0 ${sharing ? 'text-[var(--positive)]' : 'text-[var(--text-muted)]'}`}
        />
        <div className="min-w-0">
          <p className="truncate text-[13px] font-medium text-[var(--text-primary)]">
            {sharing ? 'Live location sharing active' : 'Location sharing is off'}
          </p>
          <p className="truncate font-mono text-[11px] text-[var(--text-muted)]">
            {sharing && lastUpdated
              ? `Updated: ${new Date(lastUpdated).toLocaleTimeString()}${
                  expiresAt ? ` · Expires ${new Date(expiresAt).toLocaleTimeString()}` : ''
                }`
              : 'No continuous tracking by default'}
          </p>
        </div>
      </div>
      <span
        className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
          sharing
            ? 'bg-[var(--positive-soft)] text-[var(--positive)]'
            : 'bg-[var(--bg-deep)] text-[var(--text-secondary)]'
        }`}
      >
        {sharing ? 'Active' : 'Private'}
      </span>
    </div>
  );
}

export function EmergencyContactCard({ contact, onRemove }) {
  const verified = contact.verification_status === 'verified';
  return (
    <div className="flex items-center justify-between gap-3 rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-3.5">
      <div className="flex items-center gap-3 min-w-0">
        <UserAvatar name={contact.name} size="sm" />
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <p className="truncate text-[14px] font-medium text-[var(--text-primary)]">
              {contact.name}
            </p>
            <span
              className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${
                verified
                  ? 'bg-[var(--positive-soft)] text-[var(--positive)]'
                  : 'bg-[var(--warning-soft)] text-[var(--warning)]'
              }`}
            >
              <UserCheck size={11} strokeWidth={1.5} />
              {verified ? 'Verified' : 'Pending'}
            </span>
          </div>
          <p className="truncate text-[12px] text-[var(--text-secondary)]">
            {contact.relationship} · <span className="font-mono">{contact.phone}</span>
          </p>
        </div>
      </div>
      {onRemove && (
        <button
          type="button"
          onClick={() => onRemove(contact.id)}
          aria-label={`Remove ${contact.name}`}
          className="touch-target rounded-[8px] px-2.5 text-[12px] font-medium text-[var(--negative)] hover:bg-[var(--negative-soft)]"
        >
          Revoke
        </button>
      )}
    </div>
  );
}

export function SafetyTimer({ targetIso, label = 'Next check-in' }) {
  const [remaining, setRemaining] = useState('--:--');

  useEffect(() => {
    if (!targetIso) return undefined;
    const update = () => {
      const diff = Math.max(0, Math.floor((new Date(targetIso).getTime() - Date.now()) / 1000));
      const mins = String(Math.floor(diff / 60)).padStart(2, '0');
      const secs = String(diff % 60).padStart(2, '0');
      setRemaining(`${mins}:${secs}`);
    };
    update();
    const id = setInterval(update, 1000);
    return () => clearInterval(id);
  }, [targetIso]);

  return (
    <div className="flex items-center justify-between rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] px-3.5 py-2.5">
      <div className="flex items-center gap-2 text-[13px] text-[var(--text-secondary)]">
        <Clock size={16} strokeWidth={1.5} />
        <span>{label}</span>
      </div>
      <span className="font-mono text-[16px] font-medium tabular text-[var(--text-primary)]">
        {remaining}
      </span>
    </div>
  );
}

export function IncidentCard({ incident }) {
  const statusColors = {
    notification_sent: 'bg-[var(--positive-soft)] text-[var(--positive)]',
    resolved: 'bg-[var(--positive-soft)] text-[var(--positive)]',
    notification_pending: 'bg-[var(--warning-soft)] text-[var(--warning)]',
    partially_delivered: 'bg-[var(--warning-soft)] text-[var(--warning)]',
    failed: 'bg-[var(--negative-soft)] text-[var(--negative)]',
    cancelled: 'bg-[var(--bg-deep)] text-[var(--text-secondary)]',
  };
  const badge = statusColors[incident.status] || 'bg-[var(--bg-deep)] text-[var(--text-secondary)]';

  return (
    <div className="rounded-[12px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="font-mono text-[12px] font-medium text-[var(--text-primary)]">
            {incident.id}
          </span>
          <span className="text-[12px] capitalize text-[var(--text-secondary)]">
            {incident.incident_type || 'SOS'}
          </span>
        </div>
        <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-medium ${badge}`}>
          {String(incident.status || '').replace(/_/g, ' ')}
        </span>
      </div>
      <p className="mt-1.5 font-mono text-[11px] text-[var(--text-muted)]">
        {new Date(incident.created_at).toLocaleString()}
      </p>
      {Array.isArray(incident.delivery_results) && incident.delivery_results.length > 0 && (
        <ul className="mt-2 space-y-1 border-t border-[var(--border-hairline)] pt-2 text-[12px]">
          {incident.delivery_results.map((d, i) => (
            <li key={i} className="flex items-center justify-between text-[var(--text-secondary)]">
              <span>
                {d.contact_name} ({d.channel.toUpperCase()})
              </span>
              <span className="font-mono text-[11px]">{d.status}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function VerifiedBadge({ label = 'Verified' }) {
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-[var(--positive-soft)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--positive)]">
      <ShieldCheck size={12} strokeWidth={1.5} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

export function FormattedText({ text = '' }) {
  const lines = String(text).split('\n');
  return (
    <div className="space-y-1.5 text-[13px] leading-relaxed text-[var(--text-primary)]">
      {lines.map((line, idx) => {
        if (!line.trim()) return <div key={idx} className="h-1" />;
        const parts = line.split(/(\*\*[^*]+\*\*)/g);
        return (
          <p key={idx}>
            {parts.map((part, pIdx) =>
              part.startsWith('**') && part.endsWith('**') ? (
                <strong key={pIdx} className="font-semibold">
                  {part.slice(2, -2)}
                </strong>
              ) : (
                <React.Fragment key={pIdx}>{part}</React.Fragment>
              )
            )}
          </p>
        );
      })}
    </div>
  );
}
