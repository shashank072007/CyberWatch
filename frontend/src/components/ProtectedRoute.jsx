import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../context/useAuth';
import { Shield, Loader2 } from 'lucide-react';

export const ProtectedRoute = ({ children, requireAdmin = false }) => {
  const { isAuthenticated, isAdmin, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="min-h-screen bg-[#070d19] flex flex-col items-center justify-center text-slate-300">
        <div className="relative mb-4">
          <Shield className="w-12 h-12 text-teal-400 animate-pulse" />
          <Loader2 className="w-12 h-12 text-teal-500 animate-spin absolute inset-0 opacity-40" />
        </div>
        <p className="text-sm font-mono tracking-wider text-teal-400/80">VERIFYING CYBERWATCH CREDENTIALS...</p>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  if (requireAdmin && !isAdmin) {
    return <Navigate to="/dashboard" replace />;
  }

  return children;
};
