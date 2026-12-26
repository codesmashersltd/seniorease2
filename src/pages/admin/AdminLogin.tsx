import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Mail, Key, AlertCircle, Loader2, ShieldCheck } from 'lucide-react';
import { signInWithPopup, GoogleAuthProvider } from 'firebase/auth';
import { auth, db } from '../../lib/firebase';
import { doc, getDoc, collection, query, where, getDocs, addDoc, serverTimestamp } from 'firebase/firestore';
import { apiFetch, fetchSession, loginRequest, setCsrfToken } from '../../lib/authClient';
import adminBgImage from '../../assets/images/senior_tech_support_hero_1784467941699.jpg';

export default function AdminLogin() {
  const [activeTab, setActiveTab] = useState<'email' | 'google'>('email');
  const [needsAdminSetup, setNeedsAdminSetup] = useState(false);
  const [checkingSetup, setCheckingSetup] = useState(true);
  const [name, setName] = useState('Administrator');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [unauthorizedDomain, setUnauthorizedDomain] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch('/api/auth/setup-status', { credentials: 'include' });
        if (res.ok && active) {
          const data = await res.json();
          setNeedsAdminSetup(Boolean(data.needsAdminSetup));
        }
      } catch {
        // Ignore transient status fetch issues
      } finally {
        if (active) setCheckingSetup(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleBootstrapAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch('/api/auth/bootstrap-admin', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim() || 'Administrator',
          email: email.trim(),
          password,
        }),
      });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(payload.error || 'Could not complete initial admin setup.');
        return;
      }
      setCsrfToken(payload.csrfToken || null);
      setNeedsAdminSetup(false);
      navigate('/admin/dashboard');
    } catch {
      setError('An error occurred during initial setup.');
    } finally {
      setLoading(false);
    }
  };

  const handleCustomLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const result = await loginRequest(email.trim(), password);
      if (!result.ok || !result.data) {
        setError(result.error || 'Invalid credentials. Please check your details and try again.');
        return;
      }

      const role = result.data.user.role;
      if (role !== 'admin' && role !== 'staff') {
        await apiFetch('/api/auth/logout', { method: 'POST' });
        setCsrfToken(null);
        setError('Invalid credentials. Please check your details and try again.');
        return;
      }

      navigate('/admin/dashboard');
    } catch {
      setError('An error occurred during authentication.');
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleLogin = async () => {
    setLoading(true);
    setError(null);
    setUnauthorizedDomain(null);
    try {
      const provider = new GoogleAuthProvider();
      provider.setCustomParameters({ prompt: 'select_account' });

      const result = await signInWithPopup(auth, provider);
      const user = result.user;

      const userEmail = user.email?.toLowerCase() || '';
      const isSuperAdmin = userEmail === 'yashkumars@gmail.com' || userEmail === 'admin@senioreease.com';
      const adminDoc = await getDoc(doc(db, 'admins', user.uid));

      let isEmailAdmin = false;
      try {
        if (userEmail) {
          const qAdmin = query(collection(db, 'admins'), where('email', '==', userEmail));
          const adminSnap = await getDocs(qAdmin);
          if (!adminSnap.empty) {
            isEmailAdmin = true;
          }
        }
      } catch {
        // Admin collection query optional fallback
      }

      if (adminDoc.exists() || isSuperAdmin || isEmailAdmin) {
        addDoc(collection(db, 'loginLogs'), {
          customerName: user.displayName || 'Administrator',
          customerId: 'ADMIN-GOOGLE',
          email: userEmail,
          source: 'Admin Google Auth Login',
          timestamp: serverTimestamp()
        }).catch(() => {});
        const session = await fetchSession();
        if (session?.user && (session.user.role === 'admin' || session.user.role === 'staff')) {
          navigate('/admin/dashboard');
        } else {
          setError('Google account verified for Firestore sync. Please also sign in with your administrator email and password above to start a secure server session.');
        }
      } else {
        await auth.signOut();
        setError('Access denied. Account is not authorised for admin access.');
      }
    } catch (err: any) {
      if (err.code === 'auth/unauthorized-domain' || err.message?.includes('unauthorized-domain')) {
        setUnauthorizedDomain(window.location.hostname);
        setError('This domain is not authorized in your Firebase project configuration.');
      } else if (err.code === 'auth/popup-closed-by-user') {
        setError('Sign-in popup was closed before completing authentication. Please try again.');
      } else {
        setError(err.message || 'Failed to login via Google.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative min-h-screen bg-slate-900 flex flex-col items-center justify-center p-4 overflow-hidden selection:bg-[#009688] selection:text-white">
      <div className="absolute inset-0 z-0">
        <img 
          src={adminBgImage} 
          alt="SeniorEase Admin Hub" 
          className="w-full h-full object-cover object-center opacity-50 transform scale-105 transition-all duration-[10s] ease-out"
          referrerPolicy="no-referrer"
        />
        <div className="absolute inset-0 bg-gradient-to-br from-slate-950/85 via-slate-900/60 to-teal-950/80"></div>
      </div>
      <div className="absolute top-10 left-10 w-96 h-96 bg-teal-500/20 rounded-full blur-[120px] pointer-events-none animate-pulse"></div>
      <div className="absolute bottom-10 right-10 w-96 h-96 bg-emerald-500/20 rounded-full blur-[120px] pointer-events-none"></div>

      <div className="w-full max-w-[500px] bg-slate-900/60 sm:bg-slate-900/50 backdrop-blur-xl p-8 sm:p-10 rounded-3xl shadow-[0_8px_32px_rgba(0,0,0,0.5)] border border-white/20 relative z-10 text-white">
        <div className="absolute top-0 left-0 right-0 h-2 bg-gradient-to-r from-teal-500 via-emerald-500 to-teal-600 rounded-t-3xl"></div>

        <div className="mb-8 text-center">
          <div className="w-14 h-14 bg-gradient-to-br from-teal-500/30 to-emerald-500/20 text-teal-300 border border-teal-400/30 rounded-2xl flex items-center justify-center mx-auto mb-3 shadow-inner">
            <ShieldCheck size={28} />
          </div>
          <h1 className="text-3xl font-bold text-white mb-1">
            {needsAdminSetup ? 'Initial Admin Setup' : 'Admin Portal'}
          </h1>
          <p className="text-teal-100/80 font-medium text-sm">
            {needsAdminSetup
              ? 'Create the first administrator account. Password will be hashed with Argon2id.'
              : 'Sign in with your administrator or staff account.'}
          </p>
        </div>

        {!needsAdminSetup && (
          <div className="bg-white/10 p-1.5 rounded-xl flex mb-8 border border-white/15">
            <button
              onClick={() => {
                setActiveTab('email');
                setError(null);
                setUnauthorizedDomain(null);
              }}
              className={`flex-1 py-2.5 px-4 rounded-lg text-sm font-bold transition-all duration-300 ${
                activeTab === 'email' ? 'bg-teal-600 text-white shadow-md' : 'text-teal-100/70 hover:text-white'
              }`}
            >
              Email &amp; Password
            </button>
            <button
              onClick={() => {
                setActiveTab('google');
                setError(null);
                setUnauthorizedDomain(null);
              }}
              className={`flex-1 py-2.5 px-4 rounded-lg text-sm font-bold transition-all duration-300 ${
                activeTab === 'google' ? 'bg-teal-600 text-white shadow-md' : 'text-teal-100/70 hover:text-white'
              }`}
            >
              Google
            </button>
          </div>
        )}

        {error && (
          <div className="mb-6 bg-red-950/80 border border-red-500/40 text-red-300 p-4 rounded-xl flex items-start gap-3 text-sm">
            <AlertCircle className="h-5 w-5 shrink-0 mt-0.5 text-red-400" />
            <div className="space-y-1">
              <p className="font-semibold text-white">{error}</p>
              {unauthorizedDomain && (
                <p className="text-xs text-red-200 mt-2">
                  Add <code className="bg-red-900/80 px-1.5 py-0.5 rounded font-mono text-white">{unauthorizedDomain}</code> to Firebase Authentication &gt; Authorized domains.
                </p>
              )}
            </div>
          </div>
        )}

        {checkingSetup ? (
          <div className="flex justify-center py-8">
            <Loader2 className="h-8 w-8 animate-spin text-teal-300" />
          </div>
        ) : needsAdminSetup ? (
          <form onSubmit={handleBootstrapAdmin} className="space-y-5" autoComplete="off">
            <div className="space-y-2">
              <label className="text-sm font-bold text-teal-100">Display Name</label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full h-14 bg-white/10 border border-white/25 rounded-xl px-4 text-sm text-white placeholder-teal-100/40 focus:outline-none focus:ring-2 focus:ring-teal-400"
                required
              />
            </div>

            <div className="space-y-2">
              <label className="text-sm font-bold text-teal-100">Administrator Email</label>
              <div className="relative group">
                <input
                  type="email"
                  placeholder="yashkumars@gmail.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full h-14 bg-white/10 border border-white/25 rounded-xl pl-12 pr-4 text-sm text-white placeholder-teal-100/40 focus:outline-none focus:ring-2 focus:ring-teal-400"
                  required
                />
                <Mail className="absolute left-4 top-1/2 -translate-y-1/2 h-5 w-5 text-teal-300" />
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-sm font-bold text-teal-100">Admin Password (min 10 characters)</label>
              <div className="relative group">
                <input
                  type="password"
                  placeholder="Choose a strong password"
                  autoComplete="new-password"
                  minLength={10}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full h-14 bg-white/10 border border-white/25 rounded-xl pl-12 pr-4 text-sm text-white placeholder-teal-100/40 focus:outline-none focus:ring-2 focus:ring-teal-400"
                  required
                />
                <Key className="absolute left-4 top-1/2 -translate-y-1/2 h-5 w-5 text-teal-300" />
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full h-14 bg-gradient-to-r from-teal-500 to-emerald-600 hover:from-teal-600 hover:to-emerald-700 text-white font-bold rounded-xl transition-all shadow-lg flex items-center justify-center disabled:opacity-50"
            >
              {loading ? <Loader2 className="h-6 w-6 animate-spin text-white" /> : 'Claim Administrator Account'}
            </button>
          </form>
        ) : activeTab === 'email' ? (
          <form onSubmit={handleCustomLogin} className="space-y-5" autoComplete="off">
            <div className="space-y-2">
              <label className="text-sm font-bold text-teal-100">Email Address or Staff ID</label>
              <div className="relative group">
                <input
                  type="text"
                  placeholder="you@senioreease.com"
                  autoComplete="username"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full h-14 bg-white/10 border border-white/25 rounded-xl pl-12 pr-4 text-sm text-white placeholder-teal-100/40 focus:outline-none focus:ring-2 focus:ring-teal-400 focus:border-teal-400 transition-all"
                  required
                />
                <Mail className="absolute left-4 top-1/2 -translate-y-1/2 h-5 w-5 text-teal-300" />
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-sm font-bold text-teal-100">Password</label>
              <div className="relative group">
                <input
                  type="password"
                  placeholder="••••••••"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full h-14 bg-white/10 border border-white/25 rounded-xl pl-12 pr-4 text-sm text-white placeholder-teal-100/40 focus:outline-none focus:ring-2 focus:ring-teal-400 focus:border-teal-400 transition-all"
                  required
                />
                <Key className="absolute left-4 top-1/2 -translate-y-1/2 h-5 w-5 text-teal-300" />
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full h-14 bg-gradient-to-r from-teal-500 to-emerald-600 hover:from-teal-600 hover:to-emerald-700 text-white font-bold rounded-xl transition-all shadow-lg shadow-teal-950/50 flex items-center justify-center disabled:opacity-50"
            >
              {loading ? <Loader2 className="h-6 w-6 animate-spin text-white" /> : 'Sign In'}
            </button>
          </form>
        ) : (
          <div className="space-y-6">
            <button
              onClick={handleGoogleLogin}
              disabled={loading}
              className="w-full h-14 bg-white/10 border border-white/25 rounded-xl flex items-center justify-center gap-4 hover:bg-white/20 transition-all font-bold text-white shadow-sm"
            >
              {loading ? (
                <Loader2 className="h-6 w-6 animate-spin text-teal-300" />
              ) : (
                <>
                  <img src="https://www.gstatic.com/firebasejs/ui/2.0.0/images/auth/google.svg" alt="" className="h-5 w-5" referrerPolicy="no-referrer" />
                  Sign in with Google Admin
                </>
              )}
            </button>
            <p className="text-xs text-center text-teal-100/60 italic">
              Authorized administrators only.
            </p>
          </div>
        )}

        <div className="mt-10 text-center text-sm space-y-4">
          <div className="relative py-2">
            <div className="absolute inset-0 flex items-center"><div className="w-full border-t border-white/15"></div></div>
            <div className="relative flex justify-center"><span className="bg-slate-900 px-4 text-[10px] font-black uppercase tracking-[0.2em] text-teal-200/60">Protected Session</span></div>
          </div>
          <p className="text-[11px] text-teal-100/60 leading-relaxed">
            Secured with Argon2id hashing, HttpOnly session cookies, CSRF protection, and role-based access control.
          </p>
        </div>
      </div>
    </div>
  );
}
