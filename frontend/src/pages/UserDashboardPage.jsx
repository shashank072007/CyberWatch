import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/useAuth';
import { api } from '../services/api';
import { 
  Search, 
  FileText, 
  CheckCircle2, 
  Clock, 
  PlusCircle, 
  ArrowRight, 
  History,
  Activity
} from 'lucide-react';
import { StatCard } from '../components/StatCard';
import { StatusBadge } from '../components/StatusBadge';

export const UserDashboardPage = () => {
  const { user } = useAuth();
  const [profile, setProfile] = useState(null);
  const [myReports, setMyReports] = useState([]);
  const [quickUrl, setQuickUrl] = useState('');

  useEffect(() => {
    const fetchDashboardData = async () => {
      try {
        const [profileData, reportsData] = await Promise.all([
          api.user.getProfile(),
          api.user.getMyReports(),
        ]);
        setProfile(profileData);
        setMyReports(reportsData);
      } catch (err) {
        console.error('Failed to load dashboard:', err);
      } finally {
      }
    };
    fetchDashboardData();
  }, []);

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
      {/* Welcome Banner */}
      <div className="p-6 md:p-8 rounded-2xl bg-gradient-to-r from-slate-900 via-slate-900/95 to-teal-950/40 border border-slate-800 shadow-xl relative overflow-hidden">
        <div className="max-w-2xl relative z-10">
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-teal-500/10 text-teal-400 border border-teal-500/20 text-xs font-mono mb-3">
            <span className="w-2 h-2 rounded-full bg-teal-400" />
            Active Analyst Console
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-white tracking-tight mb-2">
            Welcome back, {user?.full_name}
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Monitor your reported threat indicators, analyze suspicious links via VirusTotal & URLhaus feeds, and review community alerts.
          </p>
        </div>
      </div>

      {/* User Stats Overview */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-5">
        <StatCard
          title="Total Reports Submitted"
          value={profile?.total_submissions || 0}
          icon={FileText}
          color="sky"
          subtitle="All-time indicators submitted by you"
        />
        <StatCard
          title="Approved Community Warnings"
          value={profile?.approved_submissions || 0}
          icon={CheckCircle2}
          color="teal"
          subtitle="Verified & published to the community feed"
        />
        <StatCard
          title="Pending Moderation"
          value={profile?.pending_submissions || 0}
          icon={Clock}
          color="amber"
          subtitle="Awaiting administrative secops review"
        />
      </div>

      {/* Quick Actions & URL Scan Bar */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <Search className="w-5 h-5 text-teal-400" />
              Quick Threat Indicator Inspection
            </h2>
            <p className="text-xs text-slate-400">
              Check a URL against configured threat intelligence providers without opening the submitted page.
            </p>
          </div>
          <Link
            to="/submit-report"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-teal-400 hover:bg-teal-300 text-[#070d19] font-bold text-xs transition shadow-md shadow-teal-500/10 self-start md:self-auto shrink-0"
          >
            <PlusCircle className="w-4 h-4" />
            Submit New Threat Report
          </Link>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (quickUrl.trim()) {
              window.location.href = `/scan?indicator=${encodeURIComponent(quickUrl.trim())}`;
            }
          }}
          className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2"
        >
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={quickUrl}
              onChange={(e) => setQuickUrl(e.target.value)}
              placeholder="e.g. secure-verify-alert.login-update.xyz"
              className="w-full pl-10 pr-3.5 py-2.5 bg-slate-950/80 border border-slate-700 rounded-xl text-sm text-white placeholder-slate-500 focus:outline-none focus:border-teal-400 font-mono transition"
            />
          </div>
          <button
            type="submit"
            className="px-5 py-2.5 bg-slate-800 hover:bg-slate-700 border border-slate-600 text-teal-400 font-semibold text-xs rounded-xl transition flex items-center justify-center gap-2 shrink-0"
          >
            <Activity className="w-4 h-4" />
            Scan Now
          </button>
        </form>
      </div>

      {/* Recent Personal Submissions */}
      <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800">
        <div className="flex items-center justify-between mb-5">
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <History className="w-5 h-5 text-sky-400" />
              Your Recent Threat Submissions
            </h2>
            <p className="text-xs text-slate-400">Indicators you have flagged for community protection</p>
          </div>
          <Link
            to="/my-reports"
            className="text-xs text-teal-400 hover:text-teal-300 font-medium flex items-center gap-1"
          >
            View All ({myReports.length})
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        {myReports.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 border-y border-slate-800 text-slate-400 uppercase font-mono text-[10px]">
                <tr>
                  <th className="py-3 px-4">Indicator</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Submitted</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {myReports.slice(0, 5).map((rep) => (
                  <tr key={rep.id} className="hover:bg-slate-800/30 transition">
                    <td className="py-3 px-4 font-mono font-medium text-slate-200 truncate max-w-xs">
                      {rep.indicator}
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[11px] uppercase">
                        {rep.threat_category}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={rep.community_classification || rep.moderation_status} size="sm" />
                    </td>
                    <td className="py-3 px-4 text-slate-400 font-mono">
                      {new Date(rep.submission_timestamp).toLocaleDateString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <Link
                        to={`/reports/${rep.id}`}
                        className="text-teal-400 hover:text-teal-300 font-medium hover:underline inline-flex items-center gap-1"
                      >
                        Details
                        <ArrowRight className="w-3 h-3" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="text-center py-10 text-slate-500 text-xs">
            <p>You have not submitted any indicators yet.</p>
            <Link
              to="/submit-report"
              className="mt-3 inline-block px-4 py-2 rounded-lg bg-teal-500/10 text-teal-400 border border-teal-500/20 hover:bg-teal-500/20 transition font-medium"
            >
              Submit your first report
            </Link>
          </div>
        )}
      </div>
    </div>
  );
};
