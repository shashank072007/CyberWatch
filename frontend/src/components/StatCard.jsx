import React from 'react';

export const StatCard = ({ title, value, icon: Icon, change, subtitle }) => {
  return (
    <div className="bg-white border border-neutral-300 rounded-xl p-5 hover:border-neutral-300 transition  relative overflow-hidden group">

      
      <div className="flex items-center justify-between mb-3">
        <span className="text-neutral-600 text-sm font-medium">{title}</span>
        {Icon && (
          <div className="p-2 text-neutral-600">
            <Icon className="w-5 h-5" />
          </div>
        )}
      </div>

      <div className="flex items-baseline gap-2">
        <span className="text-3xl font-bold tracking-tight text-neutral-900 font-mono">
          {value !== undefined && value !== null ? value : '--'}
        </span>
        {change && (
          <span className="text-xs font-semibold text-neutral-600">
            {change}
          </span>
        )}
      </div>

      {subtitle && (
        <p className="text-xs text-neutral-600 mt-2">{subtitle}</p>
      )}
    </div>
  );
};
