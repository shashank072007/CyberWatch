import React from 'react';

export const ThreatScoreMeter = ({ score = 0 }) => {
  const numericScore = Math.min(100, Math.max(0, Number(score) || 0));

  let color = 'from-emerald-500 to-teal-400';
  let textColor = 'text-emerald-400';
  let label = 'Low Risk';

  if (numericScore >= 60) {
    color = 'from-rose-600 to-red-500';
    textColor = 'text-rose-400';
    label = 'Severe Threat';
  } else if (numericScore >= 25) {
    color = 'from-amber-500 to-yellow-400';
    textColor = 'text-amber-400';
    label = 'Moderate Suspicion';
  }

  return (
    <div className="flex flex-col gap-1.5 w-full">
      <div className="flex items-center justify-between text-xs md:text-sm">
        <span className="text-slate-400 font-medium">Calculated Threat Score</span>
        <div className="flex items-center gap-2">
          <span className={`font-semibold ${textColor}`}>{label}</span>
          <span className="font-mono text-slate-200 font-bold bg-slate-800/80 px-2 py-0.5 rounded border border-slate-700">
            {numericScore} / 100
          </span>
        </div>
      </div>
      <div className="h-2.5 w-full bg-slate-800 rounded-full overflow-hidden border border-slate-700/60 p-0.5">
        <div
          className={`h-full rounded-full bg-gradient-to-r ${color} transition-all duration-700 ease-out`}
          style={{ width: `${Math.max(numericScore, 4)}%` }}
        />
      </div>
    </div>
  );
};
