import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_URL || '/api/v1';

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 15000,
});

// Request Interceptor: Attach JWT token if present
apiClient.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('cyberwatch_token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response Interceptor: Graceful error handling
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      // Don't auto-redirect on login/register endpoints
      const url = error.config?.url || '';
      if (!url.includes('/auth/login') && !url.includes('/auth/register')) {
        localStorage.removeItem('cyberwatch_token');
        localStorage.removeItem('cyberwatch_user');
      }
    }
    return Promise.reject(error);
  }
);

export const api = {
  // Authentication
  auth: {
    login: async (email, password) => {
      const res = await apiClient.post('/auth/login', { email, password });
      return res.data;
    },
    register: async (fullName, email, password) => {
      const res = await apiClient.post('/auth/register', { full_name: fullName, email, password });
      return res.data;
    },
    logout: async () => {
      try {
        await apiClient.post('/auth/logout');
      } finally {
        localStorage.removeItem('cyberwatch_token');
        localStorage.removeItem('cyberwatch_user');
      }
    },
    getMe: async () => {
      const res = await apiClient.get('/auth/me');
      return res.data;
    },
  },

  // User Profile & History
  user: {
    getProfile: async () => {
      const res = await apiClient.get('/users/me');
      return res.data;
    },
    updateProfile: async (data) => {
      const res = await apiClient.patch('/users/me', data);
      return res.data;
    },
    getMyReports: async () => {
      const res = await apiClient.get('/users/me/reports');
      return res.data;
    },
    getMyAnalyses: async () => {
      const res = await apiClient.get('/users/me/analyses');
      return res.data;
    },
  },

  // Threat Intelligence Analysis
  analysis: {
    scanUrl: async (indicator, consent = true) => {
      const res = await apiClient.post('/analysis/url', {
        indicator,
        consent_external_sharing: consent,
      });
      return res.data;
    },
    getRecent: async () => {
      const res = await apiClient.get('/analysis/recent');
      return res.data;
    },
    getById: async (analysisId) => {
      const res = await apiClient.get(`/analysis/${analysisId}`);
      return res.data;
    },
    getDomainIntelligence: async (assessmentId, consent = false) => {
      const res = await apiClient.post(`/analysis/${assessmentId}/domain-intelligence`, { consent_external_sharing: consent });
      return res.data;
    },
    downloadReport: async (analysisId) => {
      const res = await apiClient.get(`/analysis/${analysisId}/report.pdf`, { responseType: 'blob' });
      return res.data;
    },
  },

  // Community Threat Reports
  reports: {
    list: async (params = {}) => {
      const res = await apiClient.get('/reports', { params });
      return res.data;
    },
    getById: async (reportId) => {
      const res = await apiClient.get(`/reports/${reportId}`);
      return res.data;
    },
    submit: async (reportData) => {
      const res = await apiClient.post('/reports', reportData);
      return res.data;
    },
    update: async (reportId, reportData) => {
      const res = await apiClient.patch(`/reports/${reportId}`, reportData);
      return res.data;
    },
    remove: async (reportId) => {
      const res = await apiClient.delete(`/reports/${reportId}`);
      return res.data;
    },
    flag: async (reportId, reason = '') => {
      const res = await apiClient.post(`/reports/${reportId}/flag`, { reason });
      return res.data;
    },
  },

  // Administrator Operations
  admin: {
    getDashboard: async () => {
      const res = await apiClient.get('/admin/dashboard');
      return res.data;
    },
    getReports: async (params = {}) => {
      const res = await apiClient.get('/admin/reports', { params });
      return res.data;
    },
    getPendingQueue: async () => {
      const res = await apiClient.get('/admin/reports/pending');
      return res.data;
    },
    moderateReport: async (reportId, data) => {
      const res = await apiClient.patch(`/admin/reports/${reportId}/status`, data);
      return res.data;
    },
    deleteReport: async (reportId) => {
      const res = await apiClient.delete(`/admin/reports/${reportId}`);
      return res.data;
    },
    getUsers: async () => {
      const res = await apiClient.get('/admin/users');
      return res.data;
    },
    updateUserStatus: async (userId, data) => {
      const res = await apiClient.patch(`/admin/users/${userId}/status`, data);
      return res.data;
    },
    getAuditLogs: async (limit = 50) => {
      const res = await apiClient.get('/admin/audit-logs', { params: { limit } });
      return res.data;
    },
    getSources: async () => {
      const res = await apiClient.get('/admin/sources');
      return res.data;
    },
    getBrands: async () => {
      const res = await apiClient.get('/admin/brands', { params: { active_only: false } });
      return res.data;
    },
    createBrand: async (data) => (await apiClient.post('/admin/brands', data)).data,
    updateBrand: async (id, data) => (await apiClient.patch(`/admin/brands/${id}`, data)).data,
    deactivateBrand: async (id) => (await apiClient.delete(`/admin/brands/${id}`)).data,
  },
};

export default apiClient;
