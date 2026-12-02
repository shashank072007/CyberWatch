import { displayIndicator } from '../services/indicator'
import { RiskAssessment } from '../components/RiskAssessment'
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
  const [scans, setScans] = useState([]);
  const [historyError, setHistoryError] = useState(false);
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
    api.user.getMyAnalyses().then(setScans).catch(() => setHistoryError(true));
  }, []);

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
      {/* Welcome Banner */}
      <div className="p-6 md:p-8 rounded-2xl     border border-neutral-300  relative overflow-hidden">
        <div className="max-w-2xl relative z-10">
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-neutral-100 text-neutral-600 border border-neutral-300 text-xs font-mono mb-3">
            <span className="w-2 h-2 rounded-full bg-black text-white" />
            Active Analyst Console
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-neutral-950 tracking-tight mb-2">
            Welcome back, {user?.full_name}
          </h1>
          <p className="text-sm text-neutral-600 leading-relaxed">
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
      <div className="p-6 rounded-2xl bg-white border border-neutral-300">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="text-lg font-bold text-neutral-950 flex items-center gap-2">
              <Search className="w-5 h-5 text-neutral-600" />
              Quick Threat Indicator Inspection
            </h2>
            <p className="text-xs text-neutral-600">
              Check a URL against configured threat intelligence providers without opening the submitted page.
            </p>
          </div>
          <Link
            to="/submit-report"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-black text-white hover:bg-neutral-800 font-bold text-xs transition   self-start md:self-auto shrink-0"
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
            <Search className="w-4 h-4 text-neutral-600 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={quickUrl}
              onChange={(e) => setQuickUrl(e.target.value)}
              placeholder="e.g. secure-verify-alert.login-update.xyz"
              className="w-full pl-10 pr-3.5 py-2.5 bg-white border border-neutral-300 rounded-xl text-sm text-neutral-950 placeholder-neutral-800 focus:outline-none focus:border-neutral-300 font-mono transition"
            />
          </div>
          <button
            type="submit"
            className="px-5 py-2.5 bg-neutral-100 hover:bg-neutral-100 border border-neutral-300 text-neutral-600 font-semibold text-xs rounded-xl transition flex items-center justify-center gap-2 shrink-0"
          >
            <Activity className="w-4 h-4" />
            Scan Now
          </button>
        </form>
      </div>

      <section className="rounded-2xl border border-neutral-300 p-6">
        <h2 className="text-lg font-bold">Recent scan history</h2>
        {historyError ? <p>Scan history could not be loaded.</p> : !scans.length && <p>No scans recorded.</p>}
        {scans.filter((row, index, all) => !row.assessment_id || all.findIndex(other => other.assessment_id === row.assessment_id) === index).map(row =>
          <article key={row.id} className="mt-4"><p className="break-all font-mono text-sm">{displayIndicator(row.indicator)}</p>
            <RiskAssessment risk={row.risk_assessment}/>{!row.risk_assessment && <p>Historical provider record · {row.classification}</p>}
          </article>)}
      </section>
      <div className="p-6 rounded-2xl bg-white border border-neutral-300">
        <div className="flex items-center justify-between mb-5">
          <div>
            <h2 className="text-lg font-bold text-neutral-950 flex items-center gap-2">
              <History className="w-5 h-5 text-neutral-600" />
              Your Recent Threat Submissions
            </h2>
            <p className="text-xs text-neutral-600">Indicators you have flagged for community protection</p>
          </div>
          <Link
            to="/my-reports"
            className="text-xs text-neutral-600 hover:text-neutral-900 font-medium flex items-center gap-1"
          >
            View All ({myReports.length})
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        {myReports.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-white border-y border-neutral-300 text-neutral-600 uppercase font-mono text-[10px]">
                <tr>
                  <th className="py-3 px-4">Indicator</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Submitted</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-300">
                {myReports.slice(0, 5).map((rep) => (
                  <tr key={rep.id} className="hover:bg-neutral-100 transition">
                    <td className="py-3 px-4 font-mono font-medium text-neutral-900 truncate max-w-xs">
                      {rep.indicator}
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded bg-neutral-100 text-neutral-900 font-mono text-[11px] uppercase">
                        {rep.threat_category}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <StatusBadge status={rep.community_classification || rep.moderation_status} size="sm" />
                    </td>
                    <td className="py-3 px-4 text-neutral-600 font-mono">
                      {new Date(rep.submission_timestamp).toLocaleDateString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <Link
                        to={`/reports/${rep.id}`}
                        className="text-neutral-600 hover:text-neutral-900 font-medium hover:underline inline-flex items-center gap-1"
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
          <div className="text-center py-10 text-neutral-600 text-xs">
            <p>You have not submitted any indicators yet.</p>
            <Link
              to="/submit-report"
              className="mt-3 inline-block px-4 py-2 rounded-lg bg-neutral-100 text-neutral-600 border border-neutral-300 hover:bg-neutral-100 transition font-medium"
            >
              Submit your first report
            </Link>
          </div>
        )}
      </div>
    </div>
  );
};
