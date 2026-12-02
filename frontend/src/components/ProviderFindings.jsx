import { ShieldAlert, TriangleAlert } from 'lucide-react'
import { StatusBadge } from './StatusBadge'

export function ProviderFindings({ providers }) {
  return <section className="mt-5 space-y-3" aria-label="Threat intelligence findings">
    <h3 className="font-semibold text-neutral-950">Threat intelligence findings</h3>
    <div className="grid gap-3 md:grid-cols-3">
      {providers.map(provider => {
        const isVirusTotal = provider.provider_name.startsWith('VirusTotal')
        const hostnameOnly = provider.threat_details?.scope === 'HOSTNAME'
        const conclusive = provider.status === 'SUCCESS' && provider.overall_classification !== 'INCONCLUSIVE'
        const malicious = provider.malicious_count || 0
        const suspicious = provider.suspicious_count || 0
        return <article key={provider.provider_name} className="space-y-2 rounded-lg border border-neutral-300 p-4">
          <h4 className="font-semibold text-neutral-950">{provider.provider_name}</h4>
          <StatusBadge status={conclusive ? provider.overall_classification : 'INCONCLUSIVE'} size="sm"/>
          {isVirusTotal && <p className="text-xs font-medium text-neutral-700">
            {hostnameOnly ? 'Hostname only' : 'Exact URL lookup'}
          </p>}
          {(conclusive || malicious > 0 || suspicious > 0) && <div className="flex flex-wrap gap-2">
            <span className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-sm font-semibold ${malicious ? 'border-red-700 bg-red-50 text-red-900' : 'border-neutral-300 text-neutral-700'}`}>
              <ShieldAlert size={15} aria-hidden="true"/>{malicious} malicious{isVirusTotal ? ' engines' : ' findings'}
            </span>
            <span className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-sm font-semibold ${suspicious ? 'border-amber-700 bg-amber-50 text-amber-950' : 'border-neutral-300 text-neutral-700'}`}>
              <TriangleAlert size={15} aria-hidden="true"/>{suspicious} suspicious{isVirusTotal ? ' engines' : ' findings'}
            </span>
          </div>}
          {!conclusive && provider.status !== 'SUCCESS' && <p className="text-xs font-medium text-neutral-700">{provider.status.replaceAll('_', ' ')}</p>}
          <p className="text-sm text-neutral-700">{provider.message}</p>
        </article>
      })}
    </div>
  </section>
}
