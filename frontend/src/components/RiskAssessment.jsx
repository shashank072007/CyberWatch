import { CircleHelp, ShieldCheck, ShieldAlert, TriangleAlert } from 'lucide-react'

const levels = {
  LOW: ['Low risk', ShieldCheck, 'bg-green-50 border-green-700 text-green-900', 'Continue exercising normal caution.'],
  MODERATE: ['Suspicious — proceed with caution', TriangleAlert, 'bg-amber-50 border-amber-700 text-amber-950', 'Verify the destination before entering credentials or payment details.'],
  HIGH: ['High risk — potentially dangerous', ShieldAlert, 'bg-red-50 border-red-700 text-red-950', 'Avoid visiting this URL.'],
  UNKNOWN: ['Inconclusive', CircleHelp, 'bg-neutral-100 border-neutral-400 text-neutral-800', 'Avoid entering passwords or payment details until you can verify the destination.'],
}

export function RiskAssessment({ risk, detailed = false }) {
  if (!risk) return null
  const legacy = risk.algorithm_version === 'cyberwatch-evidence-v1'
  const level = { ELEVATED: 'MODERATE', CRITICAL: 'HIGH' }[risk.classification] || risk.classification
  const [label, Icon, colors, action] = legacy ? levels.UNKNOWN : levels[level] || levels.UNKNOWN
  return <div className={`my-3 rounded-lg border-l-4 px-4 py-3 ${colors}`}>
    <p className="flex items-center gap-2 font-semibold"><Icon size={20} aria-hidden="true"/>
      {legacy ? `Historical assessment · ${risk.classification}` : label}</p>
    <p className="font-mono text-sm">{risk.score == null ? 'Score unavailable' : `Risk score: ${risk.score}/100`}</p>
    <p className="text-xs">Evidence confidence: {risk.evidence_confidence} · Provider coverage: {risk.coverage?.available ?? 0}/{risk.coverage?.expected ?? 3}</p>
    {detailed && <>{level === 'UNKNOWN' && <p className="mt-2 font-medium">The lookups did not establish enough evidence to rate this URL.</p>}<p className="mt-2">{legacy ? "This score uses the earlier methodology. Read the dated provider findings and moderator decision." : action}</p><ul className="mt-3 list-disc pl-5 text-sm">
      {risk.contributing_evidence?.map(item => <li key={item.source}><strong>{item.source}</strong> · {item.explanation}</li>)}
    </ul>{risk.limitations?.map(item => <p key={item} className="mt-1 text-xs">{item}</p>)}</>}
  </div>
}

