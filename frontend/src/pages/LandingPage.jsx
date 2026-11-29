import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Search } from 'lucide-react'
import { api } from '../services/api'

export function LandingPage() {
  const navigate = useNavigate()
  const [indicator, setIndicator] = useState('')
  const [reports, setReports] = useState(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let active = true
    api.reports.list({ limit: 4 }).then(result => {
      if (active) setReports(result.items)
    }).catch(() => { if (active) setFailed(true) })
    return () => { active = false }
  }, [])

  function submit(event) {
    event.preventDefault()
    if (indicator.trim()) navigate('/scan?indicator=' + encodeURIComponent(indicator.trim()))
  }

  return <main className="mx-auto w-full max-w-3xl px-6">
    <section className="py-20 text-center md:py-28">
      <h1 className="text-4xl font-semibold tracking-tight sm:text-6xl">Check a suspicious link.</h1>
      <p className="mx-auto mt-5 max-w-lg text-lg text-neutral-600">Review phishing signals and reputation reports before you open a website.</p>
      <form onSubmit={submit} className="mx-auto mt-8 flex max-w-xl flex-wrap items-center gap-2 rounded-xl border border-neutral-300 p-2">
        <Search aria-hidden="true" size={19} className="ml-2" />
        <input aria-label="URL, domain, or public IP" className="min-w-0 flex-1 p-2" placeholder="example.com" required maxLength={512} value={indicator} onChange={e => setIndicator(e.target.value)} />
        <button className="rounded-lg bg-black px-4 py-2 text-white">Continue</button>
      </form>
    </section>
    <section className="mb-16 border-t border-neutral-200 pt-6">
      <div className="flex items-baseline justify-between gap-3"><h2 className="text-xl font-semibold">Community warnings</h2><Link className="underline" to="/reports">View all</Link></div>
      {reports?.map(report => <Link key={report.id} className="block border-b border-neutral-200 py-4 hover:underline" to={'/reports/' + report.id}>{report.title}</Link>)}
      {!reports?.length && <p className="mt-4 text-neutral-600">{failed ? 'Warnings could not be loaded.' : reports ? 'No published warnings yet.' : 'Loading warnings…'}</p>}
    </section>
  </main>
}
