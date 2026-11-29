import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { 
  Search, 
  AlertTriangle, 
  CheckCircle2, 
  Activity, 
  ArrowRight, 
  Lock, 
  ShieldAlert, 
  ChevronRight,
} from 'lucide-react';
import { api } from '../services/api';
import { StatusBadge } from '../components/StatusBadge';

export const LandingPage = () => {
  const [urlInput, setUrlInput] = useState('');
  const [error, setError] = useState('');
  const [recentReports, setRecentReports] = useState([]);
  const navigate = useNavigate();

  useEffect(() => {
    const fetchData = async () => {
      try {
        const reportsData = await api.reports.list({ limit: 4 });
        setRecentReports(reportsData.items || []);

      } catch (err) {
        console.error('Failed to load public data:', err);
      }
    };
    fetchData();
  }, []);

  const handleQuickScan = (e) => {
    e.preventDefault();
    if (!urlInput.trim()) {
      setError('Please enter a URL or domain to analyze.');
      return;
    }
    setError('');
    // Navigate to scan page with the query
    navigate(`/scan?indicator=${encodeURIComponent(urlInput.trim())}`);
  };

  return (
    <div className="min-h-screen bg-[#070d19] cyber-grid">
      {/* Hero Section */}
      <section className="relative pt-16 pb-20 md:pt-24 md:pb-28 overflow-hidden">
        {/* Glowing cyber accents */}
        <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[300px] bg-gradient-to-tr from-teal-500/10 via-sky-500/10 to-indigo-500/10 blur-[100px] pointer-events-none rounded-full" />

        <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 text-center relative z-10">
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-teal-500/10 border border-teal-500/20 text-teal-400 text-xs font-mono mb-6 shadow-sm">
            <span className="w-2 h-2 rounded-full bg-teal-400 animate-pulse" />
            COMMUNITY-POWERED THREAT INTELLIGENCE & EARLY WARNING
          </div>

          <h1 className="text-4xl sm:text-6xl font-extrabold tracking-tight text-white leading-tight mb-6">
            Defend Against <span className="text-transparent bg-clip-text bg-gradient-to-r from-teal-400 via-sky-400 to-indigo-400">Phishing & Cyber Scams</span> Together
          </h1>

          <p className="text-slate-300 text-base sm:text-lg max-w-2xl mx-auto mb-10 leading-relaxed">
            Verify suspicious links using multi-engine threat intelligence from <strong>VirusTotal</strong> and <strong>URLhaus</strong>. Report emerging threats and safeguard your digital community.
          </p>

          {/* Prominent URL Scanner Form */}
          <div className="max-w-3xl mx-auto mb-8">
            <form onSubmit={handleQuickScan} className="relative group">
              <div className="relative flex flex-col sm:flex-row items-stretch sm:items-center rounded-2xl bg-slate-900/90 border-2 border-slate-700/80 p-2 shadow-2xl backdrop-blur-xl group-focus-within:border-teal-400 transition-all">
                <div className="flex items-center gap-3 px-3 py-2 flex-1">
                  <Search className="w-5 h-5 text-teal-400 shrink-0" />
                  <input
                    type="text"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="Enter suspicious URL or domain (e.g. login-update.account-verify.xyz)"
                    className="w-full bg-transparent text-white placeholder-slate-500 text-sm md:text-base focus:outline-none font-mono"
                  />
                </div>
                <button
                  type="submit"
                  className="mt-2 sm:mt-0 px-6 py-3.5 bg-gradient-to-r from-teal-500 to-teal-400 hover:from-teal-400 hover:to-teal-300 text-[#070d19] font-bold rounded-xl text-sm transition flex items-center justify-center gap-2 shadow-lg shadow-teal-500/25 shrink-0"
                >
                  <Activity className="w-4 h-4" />
                  Analyze Indicator
                </button>
              </div>
            </form>

            {error && (
              <p className="mt-2 text-rose-400 text-xs text-left font-medium flex items-center gap-1.5 px-3">
                <AlertTriangle className="w-3.5 h-3.5" />
                {error}
              </p>
            )}

            <div className="mt-3 flex flex-wrap items-center justify-center gap-4 text-xs text-slate-400 font-mono">
              <span className="flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-teal-400" /> Safe Non-Executing Inspection
              </span>
              <span className="flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-teal-400" /> VirusTotal v3 API
              </span>
              <span className="flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-teal-400" /> abuse.ch URLhaus
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* How CyberWatch Works */}
      <section className="py-16 bg-slate-900/50 border-y border-slate-800/80">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto mb-12">
            <h2 className="text-2xl sm:text-3xl font-bold text-white mb-3">How CyberWatch Protects You</h2>
            <p className="text-slate-400 text-sm">
              An end-to-end community workflow combining automated threat feeds with human moderation.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
            <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 hover:border-teal-500/40 transition relative group">
              <div className="w-12 h-12 rounded-xl bg-teal-500/10 border border-teal-500/20 text-teal-400 flex items-center justify-center mb-5 font-mono font-bold text-lg">
                01
              </div>
              <h3 className="text-lg font-bold text-slate-100 mb-2">1. Submit Indicator</h3>
              <p className="text-slate-400 text-sm leading-relaxed">
                Users encounter suspicious emails, SMS lures, or deceptive domains and submit them safely without executing payloads.
              </p>
            </div>

            <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 hover:border-sky-500/40 transition relative group">
              <div className="w-12 h-12 rounded-xl bg-sky-500/10 border border-sky-500/20 text-sky-400 flex items-center justify-center mb-5 font-mono font-bold text-lg">
                02
              </div>
              <h3 className="text-lg font-bold text-slate-100 mb-2">2. Multi-Feed Threat Scan</h3>
              <p className="text-slate-400 text-sm leading-relaxed">
                CyberWatch queries VirusTotal and abuse.ch URLhaus to calculate a composite threat risk score and flag malicious signatures.
              </p>
            </div>

            <div className="p-6 rounded-2xl bg-slate-900/80 border border-slate-800 hover:border-indigo-500/40 transition relative group">
              <div className="w-12 h-12 rounded-xl bg-indigo-500/10 border border-indigo-500/20 text-indigo-400 flex items-center justify-center mb-5 font-mono font-bold text-lg">
                03
              </div>
              <h3 className="text-lg font-bold text-slate-100 mb-2">3. Moderation & Community Alert</h3>
              <p className="text-slate-400 text-sm leading-relaxed">
                Security administrators review pending reports, classify verified threats, and publish early warnings across the network.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Live Community Threats Grid */}
      <section className="py-16 max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-8">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="w-2 h-2 rounded-full bg-rose-500 animate-ping" />
              <h2 className="text-2xl font-bold text-white">Active Community Threat Warnings</h2>
            </div>
            <p className="text-slate-400 text-xs md:text-sm">
              Reviewed and published by CyberWatch security administrators.
            </p>
          </div>
          <Link
            to="/reports"
            className="inline-flex items-center gap-1.5 text-teal-400 hover:text-teal-300 text-sm font-semibold group"
          >
            Browse All Community Reports
            <ChevronRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
          </Link>
        </div>

        {recentReports.length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {recentReports.map((report) => (
              <div
                key={report.id}
                className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 hover:border-slate-700 transition flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-center justify-between gap-2 mb-3">
                    <StatusBadge status={report.community_classification || report.moderation_status} size="sm" />
                    <span className="text-[11px] font-mono text-slate-400">
                      Category: <span className="text-slate-300 uppercase">{report.threat_category}</span>
                    </span>
                  </div>

                  <h3 className="text-base font-semibold text-white mb-2 line-clamp-1">{report.title}</h3>
                  <p className="text-xs text-slate-400 mb-4 line-clamp-2 leading-relaxed">{report.description}</p>
                </div>

                <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between text-xs">
                  <div className="font-mono text-slate-400 truncate max-w-[200px] sm:max-w-[300px]">
                    {report.indicator}
                  </div>
                  <Link
                    to={`/reports/${report.id}`}
                    className="text-teal-400 hover:text-teal-300 font-medium shrink-0 flex items-center gap-1"
                  >
                    View Evidence
                    <ArrowRight className="w-3.5 h-3.5" />
                  </Link>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-center py-12 rounded-xl bg-slate-900/40 border border-slate-800 text-slate-400">
            <p>No community reports published yet. Be the first to report an indicator!</p>
          </div>
        )}
      </section>

      {/* Cybersecurity Awareness Tips */}
      <section className="py-16 bg-slate-900/30 border-t border-slate-800/80">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto mb-12">
            <h2 className="text-2xl sm:text-3xl font-bold text-white mb-3">Cyber Threat Awareness Guide</h2>
            <p className="text-slate-400 text-sm">
              Essential tips to detect phishing, credential harvesters, and deceptive digital traps.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 text-sm">
            <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800">
              <div className="w-8 h-8 rounded-lg bg-amber-500/10 text-amber-400 flex items-center justify-center mb-3">
                <AlertTriangle className="w-4 h-4" />
              </div>
              <h4 className="font-semibold text-slate-100 mb-1.5">1. Inspect Domain Misspellings</h4>
              <p className="text-slate-400 text-xs leading-relaxed">
                Attackers use typosquatting such as `paypal-security-update.xyz` or `micosoft.com`. Always check the exact root domain before entering credentials.
              </p>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800">
              <div className="w-8 h-8 rounded-lg bg-rose-500/10 text-rose-400 flex items-center justify-center mb-3">
                <ShieldAlert className="w-4 h-4" />
              </div>
              <h4 className="font-semibold text-slate-100 mb-1.5">2. Beware Urgent Delivery Alerts</h4>
              <p className="text-slate-400 text-xs leading-relaxed">
                SMS and emails claiming a package is blocked until you pay a small fee are usually harvesting credit card CVVs or installing spyware.
              </p>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/90 border border-slate-800">
              <div className="w-8 h-8 rounded-lg bg-teal-500/10 text-teal-400 flex items-center justify-center mb-3">
                <Lock className="w-4 h-4" />
              </div>
              <h4 className="font-semibold text-slate-100 mb-1.5">3. Unsolicited High-Pay Jobs</h4>
              <p className="text-slate-400 text-xs leading-relaxed">
                Job offers promising $50-$100/hr for simple tasks that require purchasing crypto or paying upfront equipment fees are advance-fee fraud.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Call to Action */}
      <section className="py-20 text-center">
        <div className="max-w-3xl mx-auto px-4">
          <h2 className="text-3xl font-extrabold text-white mb-4">
            Ready to Protect Your Digital Footprint?
          </h2>
          <p className="text-slate-400 text-sm mb-8">
            Create an account to submit indicators, track moderation status, and collaborate with our cybersecurity team.
          </p>
          <div className="flex flex-col sm:flex-row items-center justify-center gap-3">
            <Link
              to="/register"
              className="w-full sm:w-auto px-6 py-3 rounded-xl bg-teal-400 hover:bg-teal-300 text-[#070d19] font-bold text-sm transition shadow-lg shadow-teal-500/20"
            >
              Register Free Account
            </Link>
            <Link
              to="/scan"
              className="w-full sm:w-auto px-6 py-3 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 font-semibold text-sm transition"
            >
              Analyze a URL Now
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
};
