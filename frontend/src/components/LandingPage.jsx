import React, { useState } from 'react';
import {
  ArrowRight,
  Bot,
  Compass,
  FileWarning,
  Lock,
  MapPin,
  Menu,
  Moon,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import {
  BrandMark,
  Card,
  FormattedText,
  LocationStatus,
  SafetyStatusIndicator,
} from './ui';
import { apiRequest } from '../lib/api';

const CAPABILITIES = [
  {
    icon: ShieldAlert,
    title: 'One-tap SOS',
    desc: 'Trigger an alert with a short cancellation window to prevent accidental sends while prioritizing speed.',
  },
  {
    icon: MapPin,
    title: 'Live location sharing',
    desc: 'Explicit start and stop controls with expiring, unguessable links shared only with chosen contacts.',
  },
  {
    icon: Compass,
    title: 'Smart journey tracking',
    desc: 'Set your destination and check-in interval. Missed check-ins follow your configured escalation policy.',
  },
  {
    icon: Users,
    title: 'Emergency contacts',
    desc: 'Maintain verified trusted contacts and choose who receives your Personal Safety Passport during SOS.',
  },
  {
    icon: Bot,
    title: 'AI safety assistance',
    desc: 'Calm, practical guidance with deterministic danger screening that surfaces SOS and 112 immediately.',
  },
  {
    icon: FileWarning,
    title: 'Incident reporting',
    desc: 'Log safety incidents with reference IDs and channel delivery confirmation without faking alerts.',
  },
];

const HOW_IT_WORKS = [
  { step: '01', title: 'Create your account', desc: 'Verify your email with a 6-digit OTP or Google Sign-In.' },
  { step: '02', title: 'Configure trusted contacts', desc: 'Add people you trust and manage their alert channels.' },
  { step: '03', title: 'Set up your safety profile', desc: 'Complete your Personal Safety Passport with optional medical details.' },
  { step: '04', title: 'Activate protection when needed', desc: 'Use Safe Journey check-ins, explicit location sharing, or one-tap SOS.' },
];

const PRIVACY_ITEMS = [
  'No continuous location tracking by default',
  'User-controlled location sharing with automatic expiry',
  'Encrypted communication where supported (HTTPS + HMAC-SHA256)',
  'Transparent data retention and one-click JSON data export',
  '14-day account deletion recovery and full PII scrubbing',
];

export default function LandingPage({
  theme,
  onToggleTheme,
  onEnterDemo,
  onOpenAuth,
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [previewQuery, setPreviewQuery] = useState('');
  const [previewReply, setPreviewReply] = useState(
    'Ask about planning a late commute, verifying support helplines, or how SOS works.'
  );
  const [previewDanger, setPreviewDanger] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);

  const handlePreviewAsk = async (e) => {
    e.preventDefault();
    const q = previewQuery.trim();
    if (!q) return;
    setPreviewLoading(true);
    try {
      const res = await apiRequest('/api/safety/assistant', {
        method: 'POST',
        body: { message: q, country_code: 'IN' },
      });
      setPreviewReply(res.reply);
      setPreviewDanger(Boolean(res.immediate_danger));
    } catch {
      const danger = /\b(help|sos|attack|stalking|threat|danger|assault|following)\b/i.test(q);
      setPreviewDanger(danger);
      setPreviewReply(
        danger
          ? '**Your immediate safety comes first.** Call **112** right now or activate **SOS** to alert your trusted contacts.'
          : 'Plan a **Safe Journey** with check-in intervals, keep trusted contacts verified, and use **112** or **181** (India Women Helpline) whenever you need immediate help.'
      );
    } finally {
      setPreviewLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-page)] text-[var(--text-primary)]">
      {/* Sticky Navigation */}
      <header className="liquid-glass-strong sticky top-0 z-40 border-b border-[var(--border-hairline)]">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-2 px-3 py-2.5 sm:px-6 sm:py-3">
          <a href="#top" className="focus-visible:rounded-lg">
            <BrandMark />
          </a>

          <nav className="hidden items-center gap-6 text-[13px] font-medium text-[var(--text-secondary)] md:flex">
            <a href="#features" className="hover:text-[var(--text-primary)]">Features</a>
            <a href="#how-it-works" className="hover:text-[var(--text-primary)]">How it works</a>
            <a href="#privacy" className="hover:text-[var(--text-primary)]">Privacy</a>
            <a href="#get-started" className="hover:text-[var(--text-primary)]">Get started</a>
          </nav>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
              className="touch-target flex items-center justify-center rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2.5 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            >
              {theme === 'light' ? <Moon size={17} strokeWidth={1.5} /> : <Sun size={17} strokeWidth={1.5} />}
            </button>

            <button
              type="button"
              onClick={() => onOpenAuth('register')}
              className="touch-target hidden rounded-[10px] bg-[var(--accent)] px-4 py-2 text-[13px] font-semibold text-[var(--accent-fg)] hover:bg-[var(--accent-hover)] sm:inline-flex sm:items-center"
            >
              Get Protected
            </button>

            <button
              type="button"
              onClick={() => setMenuOpen((v) => !v)}
              aria-label="Toggle navigation menu"
              aria-expanded={menuOpen}
              className="touch-target flex items-center justify-center rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2.5 md:hidden"
            >
              {menuOpen ? <X size={18} strokeWidth={1.5} /> : <Menu size={18} strokeWidth={1.5} />}
            </button>
          </div>
        </div>

        {menuOpen && (
          <div className="ws-panel-enter liquid-glass-strong border-t border-[var(--border-hairline)] px-4 py-3 md:hidden">
            <div className="flex flex-col gap-2 text-[14px] font-medium">
              <a href="#features" onClick={() => setMenuOpen(false)} className="py-2 text-[var(--text-secondary)]">Features</a>
              <a href="#how-it-works" onClick={() => setMenuOpen(false)} className="py-2 text-[var(--text-secondary)]">How it works</a>
              <a href="#privacy" onClick={() => setMenuOpen(false)} className="py-2 text-[var(--text-secondary)]">Privacy</a>
              <a href="#get-started" onClick={() => setMenuOpen(false)} className="py-2 text-[var(--text-secondary)]">Get started</a>
              <button
                type="button"
                onClick={() => {
                  setMenuOpen(false);
                  onOpenAuth('register');
                }}
                className="touch-target mt-1 rounded-[10px] bg-[var(--accent)] px-4 py-2.5 text-center font-semibold text-[var(--accent-fg)]"
              >
                Get Protected
              </button>
            </div>
          </div>
        )}
      </header>

      <main id="top" className="mx-auto max-w-6xl space-y-12 px-3 py-8 sm:space-y-16 sm:px-6 sm:py-14">
        {/* Hero Section */}
        <section className="grid items-start gap-6 sm:gap-8 lg:grid-cols-12">
          <div className="min-w-0 space-y-5 sm:space-y-6 lg:col-span-7">
            <div className="liquid-glass inline-flex items-center gap-2 rounded-full border border-[var(--border-hairline)] px-3 py-1 text-[12px] font-medium text-[var(--text-secondary)]">
              <ShieldCheck size={14} strokeWidth={1.5} className="shrink-0 text-[var(--positive)]" />
              <span>Privacy-first women&apos;s safety companion</span>
            </div>

            <h1 className="text-[clamp(1.75rem,4vw,2.65rem)] leading-[1.14] font-semibold tracking-tight text-[var(--text-primary)]">
              Your safety. Your control. Your companion.
            </h1>

            <p className="max-w-xl text-[15px] leading-relaxed text-[var(--text-secondary)]">
              A calm, trustworthy safety workspace designed for real-world journeys. Share your
              location only when you choose, check in with trusted contacts, and trigger
              deterministic SOS alerts that work even without AI.
            </p>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => onOpenAuth('register')}
                className="touch-target inline-flex items-center gap-2 rounded-[10px] bg-[var(--accent)] px-5 py-3 text-[14px] font-semibold text-[var(--accent-fg)] hover:bg-[var(--accent-hover)]"
              >
                <span>Get Protected</span>
                <ArrowRight size={16} strokeWidth={1.5} />
              </button>

              <button
                type="button"
                onClick={onEnterDemo}
                className="touch-target inline-flex items-center gap-2 rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-card)] px-5 py-3 text-[14px] font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-raised)]"
              >
                <span>Explore Demo</span>
              </button>
            </div>

            <p className="text-[12px] text-[var(--text-muted)]">
              Guest Demo runs locally with zero cloud account or personal data storage.
            </p>
          </div>

          {/* Interactive Previews */}
          <div className="min-w-0 space-y-4 lg:col-span-5">
            <Card className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-[12px] font-medium text-[var(--text-secondary)]">
                  Safety Status Preview
                </span>
                <SafetyStatusIndicator status="safe" />
              </div>
              <LocationStatus sharing={false} />
            </Card>

            <Card className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Bot size={16} strokeWidth={1.5} className="text-[var(--accent)]" />
                  <span className="text-[13px] font-semibold">AI Safety Assistant Preview</span>
                </div>
                {previewDanger && (
                  <span className="rounded-full bg-[var(--negative-soft)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--emergency)]">
                    Emergency Priority
                  </span>
                )}
              </div>

              <div className="rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] p-3">
                <FormattedText text={previewReply} />
              </div>

              <form onSubmit={handlePreviewAsk} className="flex gap-2">
                <input
                  type="text"
                  value={previewQuery}
                  onChange={(e) => setPreviewQuery(e.target.value)}
                  placeholder="Try: How do I plan a late commute?"
                  aria-label="Ask AI Safety Assistant preview"
                  className="touch-target flex-1 rounded-[10px] border border-[var(--border-strong)] bg-[var(--input-bg)] px-3 text-[13px] text-[var(--text-primary)]"
                />
                <button
                  type="submit"
                  disabled={previewLoading}
                  aria-label="Send preview question"
                  className="touch-target flex items-center justify-center rounded-[10px] bg-[var(--accent)] px-3.5 text-[var(--accent-fg)] hover:bg-[var(--accent-hover)] disabled:opacity-60"
                >
                  <Send size={16} strokeWidth={1.5} />
                </button>
              </form>
            </Card>
          </div>
        </section>

        {/* Capabilities Section */}
        <section id="features" className="space-y-6">
          <div>
            <h2 className="text-[22px] font-semibold">Built for calm, reliable protection</h2>
            <p className="mt-1 text-[14px] text-[var(--text-secondary)]">
              Every core safety workflow is deterministic and never depends exclusively on AI.
            </p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {CAPABILITIES.map((cap) => {
              const Icon = cap.icon;
              return (
                <Card key={cap.title} className="space-y-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-[10px] bg-[var(--accent-soft)] text-[var(--accent)]">
                    <Icon size={18} strokeWidth={1.5} />
                  </div>
                  <h3 className="text-[15px] font-semibold">{cap.title}</h3>
                  <p className="text-[13px] text-[var(--text-secondary)]">{cap.desc}</p>
                </Card>
              );
            })}
          </div>
        </section>

        {/* How it works */}
        <section id="how-it-works" className="space-y-6">
          <div>
            <h2 className="text-[22px] font-semibold">How it works</h2>
            <p className="mt-1 text-[14px] text-[var(--text-secondary)]">
              Verified onboarding ensures your trusted contacts and emergency preferences are ready before you need them.
            </p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {HOW_IT_WORKS.map((item) => (
              <Card key={item.step} className="space-y-2">
                <span className="font-mono text-[12px] font-medium text-[var(--accent)]">
                  {item.step}
                </span>
                <h3 className="text-[15px] font-semibold">{item.title}</h3>
                <p className="text-[13px] text-[var(--text-secondary)]">{item.desc}</p>
              </Card>
            ))}
          </div>
        </section>

        {/* Privacy Section */}
        <section id="privacy">
          <Card className="grid gap-6 lg:grid-cols-12">
            <div className="space-y-3 lg:col-span-5">
              <div className="inline-flex h-10 w-10 items-center justify-center rounded-[10px] bg-[var(--positive-soft)] text-[var(--positive)]">
                <Lock size={19} strokeWidth={1.5} />
              </div>
              <h2 className="text-[22px] font-semibold">Privacy by default</h2>
              <p className="text-[13px] text-[var(--text-secondary)]">
                WomenSafe AI is a personal safety companion, never a surveillance tool. You control
                who sees your information, for how long, and when it is deleted.
              </p>
            </div>
            <ul className="space-y-2.5 lg:col-span-7">
              {PRIVACY_ITEMS.map((item) => (
                <li
                  key={item}
                  className="flex items-start gap-2.5 rounded-[10px] border border-[var(--border-hairline)] bg-[var(--bg-raised)] px-3.5 py-2.5 text-[13px]"
                >
                  <ShieldCheck size={16} strokeWidth={1.5} className="mt-0.5 shrink-0 text-[var(--positive)]" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </Card>
        </section>

        {/* Get Started / Authentication Section */}
        <section id="get-started">
          <Card className="flex flex-col items-start justify-between gap-6 sm:flex-row sm:items-center">
            <div className="space-y-1.5">
              <h2 className="text-[20px] font-semibold">Ready to set up your safety companion?</h2>
              <p className="text-[13px] text-[var(--text-secondary)]">
                Register with email + OTP verification, sign in with Google, or explore Guest Demo immediately.
              </p>
            </div>
            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                onClick={() => onOpenAuth('login')}
                className="touch-target rounded-[10px] border border-[var(--border-strong)] bg-[var(--bg-raised)] px-4 py-2.5 text-[13px] font-semibold text-[var(--text-primary)]"
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => onOpenAuth('register')}
                className="touch-target rounded-[10px] bg-[var(--accent)] px-5 py-2.5 text-[13px] font-semibold text-[var(--accent-fg)] hover:bg-[var(--accent-hover)]"
              >
                Create Verified Account
              </button>
            </div>
          </Card>
        </section>
      </main>
    </div>
  );
}
