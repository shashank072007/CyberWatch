import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../context/useAuth';
import { Shield, Loader2 } from 'lucide-react';

export const ProtectedRoute = ({ children, requireAdmin = false }) => {
  const { isAuthenticated, isAdmin, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="min-h-screen bg-white flex flex-col items-center justify-center text-neutral-900">
        <div className="relative mb-4">
          <Shield className="w-12 h-12 text-neutral-600 " />
          <Loader2 className="w-12 h-12 text-neutral-600 animate-spin absolute inset-0 opacity-40" />
        </div>
        <p className="text-sm font-mono tracking-wider text-neutral-600">VERIFYING CYBERWATCH CREDENTIALS...</p>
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
