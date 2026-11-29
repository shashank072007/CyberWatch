import React, { useState } from 'react';
import { useNavigate, useLocation, Link } from 'react-router-dom';
import { useAuth } from '../context/useAuth';
import { Lock, Mail, AlertTriangle, ArrowRight, KeyRound } from 'lucide-react';

export const LoginPage = () => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = location.state?.from?.pathname || '/dashboard';

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const user = await login(email, password);
      if (user.role === 'ADMIN') {
        navigate('/admin');
      } else {
        navigate(from, { replace: true });
      }
    } catch (err) {
      console.error('Login error:', err);
      const detail = err.response?.data?.detail || 'Authentication failed. Please verify your email and password.';
      setError(detail);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-[85vh] flex items-center justify-center px-4 py-12 cyber-grid">
      <div className="w-full max-w-md bg-white border border-neutral-300 rounded-2xl p-6 sm:p-8   relative">
        <div className="text-center mb-6">
          <div className="w-12 h-12 rounded-xl bg-neutral-100 border border-neutral-300 text-neutral-600 flex items-center justify-center mx-auto mb-3">
            <Lock className="w-6 h-6" />
          </div>
          <h2 className="text-2xl font-bold text-neutral-950 tracking-tight">Access CyberWatch</h2>
          <p className="text-xs text-neutral-600 mt-1">Authenticate to access reporting tools and threat intelligence</p>
        </div>

        {error && (
          <div className="mb-5 p-3 rounded-xl bg-neutral-100 border border-neutral-300 text-neutral-600 text-xs flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-neutral-900 mb-1.5">Email Address</label>
            <div className="relative">
              <Mail className="w-4 h-4 text-neutral-600 absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@cyberwatch.org"
                className="w-full pl-10 pr-3.5 py-2.5 bg-white border border-neutral-300 rounded-xl text-sm text-neutral-950 placeholder-neutral-800 focus:outline-none focus:border-neutral-300 transition"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-neutral-900 mb-1.5">Account Password</label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-neutral-600 absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full pl-10 pr-3.5 py-2.5 bg-white border border-neutral-300 rounded-xl text-sm text-neutral-950 placeholder-neutral-800 focus:outline-none focus:border-neutral-300 transition"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full mt-2 py-3 px-4 bg-black text-white hover:bg-neutral-800 font-bold rounded-xl text-sm transition   disabled:opacity-50 flex items-center justify-center gap-2"
          >
            {loading ? 'Authenticating...' : 'Sign In to Platform'}
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>

        <p className="mt-6 text-center text-xs text-neutral-600">
          New to CyberWatch?{' '}
          <Link to="/register" className="text-neutral-600 hover:underline font-medium">
            Create an account
          </Link>
        </p>
      </div>
    </div>
  );
};
