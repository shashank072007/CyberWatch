import React from 'react';

export const ThreatScoreMeter = ({ score = 0 }) => {
  const numericScore = Math.min(100, Math.max(0, Number(score) || 0));

  let textColor = 'text-neutral-600';
  let label = 'Low Risk';

  if (numericScore >= 60) {
    textColor = 'text-neutral-600';
    label = 'Severe Threat';
  } else if (numericScore >= 25) {
    textColor = 'text-neutral-600';
    label = 'Moderate Suspicion';
  }

  return (
    <div className="flex flex-col gap-1.5 w-full">
      <div className="flex items-center justify-between text-xs md:text-sm">
        <span className="text-neutral-600 font-medium">Calculated Threat Score</span>
        <div className="flex items-center gap-2">
          <span className={`font-semibold ${textColor}`}>{label}</span>
          <span className="font-mono text-neutral-900 font-bold bg-neutral-100 px-2 py-0.5 rounded border border-neutral-300">
            {numericScore} / 100
          </span>
        </div>
      </div>
      <div className="h-2.5 w-full bg-neutral-100 rounded-full overflow-hidden border border-neutral-300 p-0.5">
        <div
          className={`h-full rounded-full bg-neutral-900`}
          style={{ width: `${numericScore}%` }}
        />
      </div>
    </div>
  );
};
