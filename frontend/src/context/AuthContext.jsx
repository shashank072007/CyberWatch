import React, { useState, useEffect } from 'react';
import { api } from '../services/api';
import { AuthContext } from './authContextValue';

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('cyberwatch_user');
    return saved ? JSON.parse(saved) : null;
  });
  const [token, setToken] = useState(() => localStorage.getItem('cyberwatch_token') || null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const initAuth = async () => {
      const storedToken = localStorage.getItem('cyberwatch_token');
      if (storedToken) {
        try {
          const freshUser = await api.auth.getMe();
          setUser(freshUser);
          localStorage.setItem('cyberwatch_user', JSON.stringify(freshUser));
        } catch (err) {
          console.warn('Session expired or invalid token:', err);
          setUser(null);
          setToken(null);
          localStorage.removeItem('cyberwatch_token');
          localStorage.removeItem('cyberwatch_user');
        }
      }
      setLoading(false);
    };

    initAuth();
  }, []);

  const login = async (email, password) => {
    const res = await api.auth.login(email, password);
    setToken(res.access_token);
    setUser(res.user);
    localStorage.setItem('cyberwatch_token', res.access_token);
    localStorage.setItem('cyberwatch_user', JSON.stringify(res.user));
    return res.user;
  };

  const register = async (fullName, email, password) => {
    const res = await api.auth.register(fullName, email, password);
    setToken(res.access_token);
    setUser(res.user);
    localStorage.setItem('cyberwatch_token', res.access_token);
    localStorage.setItem('cyberwatch_user', JSON.stringify(res.user));
    return res.user;
  };

  const logout = async () => {
    try {
      await api.auth.logout();
    } catch {
      // Ignore network errors during logout
    } finally {
      setUser(null);
      setToken(null);
      localStorage.removeItem('cyberwatch_token');
      localStorage.removeItem('cyberwatch_user');
    }
  };

  const refreshUser = async () => {
    try {
      const updated = await api.auth.getMe();
      setUser(updated);
      localStorage.setItem('cyberwatch_user', JSON.stringify(updated));
      return updated;
    } catch (err) {
      console.error('Failed to refresh user:', err);
    }
  };

  const isAuthenticated = !!token && !!user;
  const isAdmin = user?.role === 'ADMIN';

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        loading,
        isAuthenticated,
        isAdmin,
        login,
        register,
        logout,
        refreshUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};
