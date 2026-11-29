import React from 'react';
import { Shield, Heart, AlertOctagon } from 'lucide-react';
import { Link } from 'react-router-dom';

const CURRENT_YEAR = new Date().getFullYear();

export const Footer = () => {
  return (
    <footer className="bg-slate-950 border-t border-slate-900 text-slate-400 text-xs py-12 mt-auto">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-8 mb-8">
          {/* Brand & Purpose */}
          <div className="md:col-span-2 space-y-3">
            <div className="flex items-center gap-2 text-white font-bold text-base">
              <Shield className="w-5 h-5 text-teal-400" />
              <span>CyberWatch Platform</span>
            </div>
            <p className="text-slate-400 text-xs leading-relaxed max-w-md">
              A community-driven cyber threat intelligence and early warning platform empowering internet users
              to identify malicious digital indicators, inspect phishing infrastructure, and disseminate reliable security alerts.
            </p>
            <p className="pt-2 text-[11px] text-slate-500">
              Provider availability depends on configured credentials and upstream services.
            </p>
          </div>

          {/* Platform Navigation */}
          <div>
            <h4 className="text-slate-200 font-semibold mb-3 tracking-wide uppercase text-[11px]">Quick Access</h4>
            <ul className="space-y-2">
              <li>
                <Link to="/scan" className="hover:text-teal-400 transition">Threat Scanner</Link>
              </li>
              <li>
                <Link to="/reports" className="hover:text-teal-400 transition">Community Warnings</Link>
              </li>
              <li>
                <Link to="/submit-report" className="hover:text-teal-400 transition">Submit New Indicator</Link>
              </li>
              <li>
                <Link to="/login" className="hover:text-teal-400 transition">SecOps Login</Link>
              </li>
            </ul>
          </div>

          {/* Intelligence Partners & Disclaimer */}
          <div>
            <h4 className="text-slate-200 font-semibold mb-3 tracking-wide uppercase text-[11px]">Intelligence Feeds</h4>
            <ul className="space-y-2">
              <li className="flex items-center gap-1.5">
                <span>VirusTotal API v3 integration</span>
              </li>
              <li className="flex items-center gap-1.5">
                <span>abuse.ch URLhaus integration</span>
              </li>
              <li className="flex items-center gap-1.5 text-slate-500">
                <span>AbuseIPDB and URL feature analysis</span>
              </li>
            </ul>
          </div>
        </div>

        {/* Responsible Handling Disclaimer */}
        <div className="p-3.5 rounded-lg bg-slate-900/60 border border-slate-800 mb-8 flex items-start gap-3 text-[11px] text-slate-400 leading-relaxed">
          <AlertOctagon className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <p>
            <strong className="text-slate-200 font-medium">Safe handling:</strong> Indicator scans do not open submitted web pages. Optional domain checks make bounded DNS, RDAP and TLS metadata requests after explicit consent. Provider results may be unavailable and should be reviewed as evidence, not a guarantee of safety.
          </p>
        </div>

        {/* Bottom Bar */}
        <div className="pt-6 border-t border-slate-900 flex flex-col sm:flex-row items-center justify-between gap-4 text-slate-500 text-[11px]">
          <p>© {CURRENT_YEAR} CyberWatch. Built for a community cybersecurity project.</p>
          <p className="flex items-center gap-1">
            Engineered with <Heart className="w-3.5 h-3.5 text-rose-500 fill-rose-500" /> for community digital safety.
          </p>
        </div>
      </div>
    </footer>
  );
};
