import React, { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged } from 'firebase/auth';
import { Loader2 } from 'lucide-react';
import { auth, isFirebaseConfigured, signOut } from './lib/firebase';
import { apiRequest, cacheProfileMetadata, clearUserCaches } from './lib/api';
import { ToastHost } from './components/ui';
import LandingPage from './components/LandingPage';
import AuthGate from './components/AuthGate';
import Dashboard from './components/Dashboard';
import StealthAdmin from './components/StealthAdmin';

const STEALTH_ADMIN_PATH = (import.meta.env.VITE_STEALTH_ADMIN_PATH || '').trim();

export default function App() {
  const [theme, setTheme] = useState(() => localStorage.getItem('ws_theme') || 'light');
  const [view, setView] = useState('landing'); // 'landing' | 'auth' | 'dashboard' | 'stealth_admin'
  const [authMode, setAuthMode] = useState('register');
  const [isDemo, setIsDemo] = useState(false);

  const [firebaseUser, setFirebaseUser] = useState(null);
  const [authReady, setAuthReady] = useState(!isFirebaseConfigured);
  const [sessionGate, setSessionGate] = useState(null);
  const [gateError, setGateError] = useState('');
  const [toasts, setToasts] = useState([]);

  // Persist theme under ws_theme
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('ws_theme', theme);
  }, [theme]);

  const addToast = useCallback((message, type = 'success') => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((prev) => [...prev, { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 5000);
  }, []);

  const dismissToast = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const refreshGate = useCallback(async (userOverride = null) => {
    const u = userOverride || firebaseUser;
    if (!u) {
      setSessionGate(null);
      setGateError('');
      return;
    }
    try {
      const token = await u.getIdToken(true);
      const pendingTier = localStorage.getItem('ws_pending_account_tier');
      const gate = await apiRequest('/api/auth/session/init', {
        method: 'POST',
        token,
        body: pendingTier === 'trial_14d' ? { account_tier: 'trial_14d' } : undefined,
      });
      if (pendingTier) {
        localStorage.removeItem('ws_pending_account_tier');
      }
      setSessionGate(gate);
      setGateError('');
      cacheProfileMetadata(u.uid, gate.account);
      if (gate.gate_passed) {
        setView((prev) => (prev === 'stealth_admin' ? prev : 'dashboard'));
      } else {
        setView((prev) => (prev === 'stealth_admin' ? prev : 'auth'));
      }
    } catch (err) {
      localStorage.removeItem('ws_pending_account_tier');
      setSessionGate(null);
      setGateError(err.message);
      addToast(err.message, 'error');
      setView((prev) => (prev === 'stealth_admin' ? prev : 'auth'));
    }
  }, [firebaseUser, addToast]);

  // Check stealth admin route only if explicitly configured
  useEffect(() => {
    if (STEALTH_ADMIN_PATH && window.location.pathname === STEALTH_ADMIN_PATH) {
      setView('stealth_admin');
    }
  }, []);

  // Listen to Firebase auth state changes
  useEffect(() => {
    if (!isFirebaseConfigured || !auth) return undefined;
    const unsub = onAuthStateChanged(auth, async (user) => {
      setFirebaseUser(user);
      if (user) {
        setIsDemo(false);
        await refreshGate(user);
      } else {
        setSessionGate(null);
      }
      setAuthReady(true);
    });
    return unsub;
  }, [refreshGate]);

  const handleToggleTheme = () => {
    setTheme((prev) => (prev === 'light' ? 'dark' : 'light'));
  };

  const handleEnterDemo = () => {
    setIsDemo(true);
    setView('dashboard');
  };

  const handleSignOut = async () => {
    if (isDemo) {
      setIsDemo(false);
      setView('landing');
      return;
    }
    if (firebaseUser) {
      clearUserCaches(firebaseUser.uid);
    }
    if (auth) {
      await signOut(auth);
    }
    setSessionGate(null);
    setView('landing');
  };

  if (!authReady) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[var(--bg-page)]">
        <Loader2 size={28} className="ws-spinner text-[var(--accent)]" />
      </div>
    );
  }

  return (
    <>
      {view === 'stealth_admin' && STEALTH_ADMIN_PATH && (
        <StealthAdmin
          firebaseUser={firebaseUser}
          onToast={addToast}
          onExit={() => setView('landing')}
        />
      )}

      {view === 'landing' && (
        <LandingPage
          theme={theme}
          onToggleTheme={handleToggleTheme}
          onEnterDemo={handleEnterDemo}
          onOpenAuth={(mode) => {
            setAuthMode(mode);
            setView('auth');
          }}
        />
      )}

      {view === 'auth' && (
        <AuthGate
          initialMode={authMode}
          firebaseUser={firebaseUser}
          sessionGate={sessionGate}
          gateError={gateError}
          onRefreshGate={() => refreshGate()}
          onSignOut={handleSignOut}
          onBack={() => setView('landing')}
          onEnterDemo={handleEnterDemo}
          onToast={addToast}
        />
      )}

      {view === 'dashboard' && (isDemo || sessionGate?.gate_passed) && (
        <Dashboard
          isDemo={isDemo}
          firebaseUser={firebaseUser}
          sessionGate={sessionGate}
          theme={theme}
          onToggleTheme={handleToggleTheme}
          onSignOut={handleSignOut}
          onToast={addToast}
          onRefreshGate={() => refreshGate()}
        />
      )}

      <ToastHost toasts={toasts} onDismiss={dismissToast} />
    </>
  );
}
