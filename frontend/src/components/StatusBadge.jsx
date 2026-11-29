import React from 'react';
import { ShieldAlert, ShieldCheck, AlertTriangle, HelpCircle, Clock, CheckCircle2, XCircle } from 'lucide-react';

export const StatusBadge = ({ status, size = 'md' }) => {
  const norm = (status || '').toUpperCase();

  const configs = {
    // Threat Classifications
    POTENTIALLY_MALICIOUS: {
      label: 'Potentially Malicious',
      bg: 'bg-rose-500/10 border-rose-500/30 text-rose-400',
      icon: ShieldAlert,
    },
    CONFIRMED_MALICIOUS: {
      label: 'Confirmed Malicious',
      bg: 'bg-rose-600/15 border-rose-500/40 text-rose-400 font-semibold',
      icon: ShieldAlert,
    },
    SUSPICIOUS: {
      label: 'Suspicious',
      bg: 'bg-amber-500/10 border-amber-500/30 text-amber-400',
      icon: AlertTriangle,
    },
    NO_THREAT_DETECTED: {
      label: 'No Threat Detected',
      bg: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400',
      icon: ShieldCheck,
    },
    BENIGN: {
      label: 'Benign / Clean',
      bg: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400',
      icon: ShieldCheck,
    },
    INCONCLUSIVE: {
      label: 'Inconclusive',
      bg: 'bg-slate-500/10 border-slate-500/30 text-slate-300',
      icon: HelpCircle,
    },

    // Moderation Statuses
    PENDING: {
      label: 'Pending Review',
      bg: 'bg-sky-500/10 border-sky-500/30 text-sky-400',
      icon: Clock,
    },
    UNDER_REVIEW: {
      label: 'Under Review',
      bg: 'bg-indigo-500/10 border-indigo-500/30 text-indigo-400',
      icon: Clock,
    },
    APPROVED: {
      label: 'Approved Warning',
      bg: 'bg-teal-500/10 border-teal-500/30 text-teal-400',
      icon: CheckCircle2,
    },
    REJECTED: {
      label: 'Rejected',
      bg: 'bg-slate-600/10 border-slate-600/30 text-slate-400',
      icon: XCircle,
    },

    // Publication Statuses
    PUBLISHED: {
      label: 'Published',
      bg: 'bg-teal-500/10 border-teal-500/30 text-teal-400',
      icon: CheckCircle2,
    },
    DRAFT: {
      label: 'Draft',
      bg: 'bg-slate-500/10 border-slate-500/30 text-slate-400',
      icon: Clock,
    },
  };

  const config = configs[norm] || {
    label: status || 'Unknown',
    bg: 'bg-slate-700/30 border-slate-600 text-slate-300',
    icon: HelpCircle,
  };

  const Icon = config.icon;
  const sizeClasses = size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-3 py-1 text-xs md:text-sm';

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border backdrop-blur-sm ${config.bg} ${sizeClasses}`}
    >
      <Icon className={size === 'sm' ? 'w-3 h-3' : 'w-4 h-4'} />
      <span>{config.label}</span>
    </span>
  );
};
