import { displayIndicator } from '../services/indicator'
import { RiskAssessment } from '../components/RiskAssessment'
import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { api } from '../services/api'

const card = 'rounded-2xl border border-neutral-300 bg-white p-5'
const button = 'rounded-lg border border-neutral-300 px-3 py-2 text-xs text-neutral-900 hover:border-neutral-300'

export function AdminConsole() {
  const location = useLocation()
  const [data, setData] = useState([])
  const [stats, setStats] = useState(null)
  const [sources, setSources] = useState([])
  const [error, setError] = useState('')
  const [refresh, setRefresh] = useState(0)
  const [brandForm, setBrandForm] = useState({ brand_name: '', official_domain: '', legitimate_domains: '', category: '', verification_source: '' })
  const path = location.pathname
  const page = path.endsWith('/audit-logs') ? 'audit' : path.endsWith('/moderation') ? 'moderation'
    : path.endsWith('/users') ? 'users' : path.endsWith('/reports') ? 'reports' : path.endsWith('/brands') ? 'brands' : 'dashboard'

  useEffect(() => {
    const request = page === 'audit' ? api.admin.getAuditLogs()
      : page === 'moderation' ? api.admin.getPendingQueue()
      : page === 'users' ? api.admin.getUsers()
      : page === 'reports' ? api.admin.getReports({ limit: 100 })
      : page === 'brands' ? api.admin.getBrands()
      : Promise.all([api.admin.getDashboard(), api.admin.getSources()])
    request.then(result => {
      setError('')
      if (page === 'dashboard') { setStats(result[0]); setSources(result[1]) }
      else setData(page === 'reports' || page === 'brands' ? result.items : result)
    }).catch(() => setError('The requested administrator data could not be loaded.'))
  }, [page, refresh])

  const moderate = async (report, status) => {
    let classification
    if (status === 'APPROVED') {
      classification = window.prompt('Classification: CONFIRMED_MALICIOUS, BENIGN, or INCONCLUSIVE')
      if (!classification) return
    }
    try {
      await api.admin.moderateReport(report.id, { moderation_status: status, community_classification: classification })
      setRefresh(value => value + 1)
    } catch (e) { setError(e.response?.data?.detail || 'Moderation action failed.') }
  }

  const removeReport = async id => {
    if (!window.confirm('Permanently delete this report?')) return
    try { await api.admin.deleteReport(id); setRefresh(value => value + 1) }
    catch (e) { setError(e.response?.data?.detail || 'Report deletion failed.') }
  }

  const updateUser = async user => {
    try { await api.admin.updateUserStatus(user.id, { is_active: !user.is_active }); setRefresh(value => value + 1) }
    catch (e) { setError(e.response?.data?.detail || 'User update failed.') }
  }

  const saveBrand = async event => {
    event.preventDefault(); setError('')
    try {
      await api.admin.createBrand({ ...brandForm, legitimate_domains: brandForm.legitimate_domains.split(',').map(item => item.trim()).filter(Boolean) })
      setBrandForm({ brand_name: '', official_domain: '', legitimate_domains: '', category: '', verification_source: '' })
      setRefresh(value => value + 1)
    } catch (e) { setError(e.response?.data?.detail || 'Verified brand could not be saved.') }
  }

  const updateBrand = async (brand, event) => {
    event.preventDefault(); setError('')
    const form = new FormData(event.currentTarget)
    try {
      await api.admin.updateBrand(brand.id, {
        brand_name: form.get('brand_name'), official_domain: form.get('official_domain'),
        legitimate_domains: String(form.get('legitimate_domains')).split(',').map(item => item.trim()).filter(Boolean),
        category: form.get('category') || null, verification_source: form.get('verification_source'),
      })
      setRefresh(value => value + 1)
    } catch (e) { setError(e.response?.data?.detail || 'Verified brand could not be updated.') }
  }

  const titles = { dashboard: 'Administrator dashboard', moderation: 'Moderation queue', reports: 'Reports and flags', users: 'User management', audit: 'Audit log', brands: 'Verified brand registry' }
  return <main className="mx-auto max-w-6xl space-y-5 px-4 py-10">
    <header><p className="font-mono text-xs uppercase tracking-widest text-neutral-900">Protected operations</p><h1 className="mt-2 text-3xl font-bold text-neutral-950">{titles[page]}</h1></header>
    <nav className="flex flex-wrap gap-4 text-sm"><Link className="text-neutral-900" to="/admin">Overview</Link><Link className="text-neutral-900" to="/admin/moderation">Review queue</Link><Link className="text-neutral-900" to="/admin/reports">Reports and flags</Link><Link className="text-neutral-900" to="/admin/users">Users</Link><Link className="text-neutral-900" to="/admin/brands">Verified brands</Link><Link className="text-neutral-900" to="/admin/audit-logs">Audit log</Link></nav>
    {error && <p role="alert" className="text-neutral-900">{error}</p>}
    {page === 'dashboard' && stats && <>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">{[['Users', stats.total_users], ['Reports', stats.total_reports], ['Pending', stats.pending_reports], ['Flagged', stats.flagged_reports], ['Analyses', stats.total_analyses], ['Approved', stats.approved_reports], ['Rejected', stats.rejected_reports]].map(([name, value]) => <div key={name} className={card}><p className="text-sm text-neutral-600">{name}</p><p className="mt-2 text-2xl font-bold text-neutral-950">{value}</p></div>)}</div>
      <section className={card}><h2 className="font-semibold text-neutral-950">Threat intelligence providers</h2><div className="mt-3 grid gap-3 sm:grid-cols-2">{sources.map(source => <div key={source.name} className="rounded-xl border border-neutral-300 p-4"><div className="flex justify-between gap-3"><b className="text-neutral-950">{source.name}</b><span className="text-xs text-neutral-900">{source.status}</span></div><p className="mt-2 text-xs text-neutral-600">{source.mode}</p></div>)}</div></section>
    </>}
    {page === 'audit' && data.map(log => <article key={log.id} className={card}><div className="flex flex-wrap justify-between gap-2"><b className="text-neutral-950">{log.action}</b><time className="text-xs text-neutral-600">{new Date(log.created_at).toLocaleString()}</time></div><p className="mt-2 text-sm text-neutral-600">{log.admin_name} · {log.target_type} #{log.target_id}</p><p className="mt-2 break-all text-xs text-neutral-600">{log.details}</p></article>)}
    {page === 'brands' && <>
      <form onSubmit={saveBrand} className={`${card} grid gap-3 md:grid-cols-2`}>
        <h2 className="md:col-span-2 font-semibold text-neutral-950">Add an administrator-verified brand</h2>
        {[["brand_name", "Brand name"], ["official_domain", "Official domain"], ["legitimate_domains", "Authorized domains (comma separated)"], ["category", "Category"], ["verification_source", "Verification source"]].map(([name, label]) => <label key={name} className="text-sm text-neutral-600">{label}<input required={name !== 'legitimate_domains' && name !== 'category'} name={name} maxLength={name === 'verification_source' ? 500 : 253} value={brandForm[name]} onChange={event => setBrandForm({ ...brandForm, [name]: event.target.value })} className="mt-1 w-full rounded-lg border border-neutral-300 px-3 py-2" /></label>)}
        <p className="md:col-span-2 text-xs text-neutral-600">Enter domains only and record the source used to verify official ownership. CyberWatch does not preload unverified brands.</p>
        <button className={`${button} md:col-span-2 justify-self-start`}>Save verified brand</button>
      </form>
      {data.map(brand => <article key={brand.id} className={card}>
        <div className="flex flex-wrap items-center justify-between gap-2"><div><b className="text-neutral-950">{brand.brand_name}</b><p className="text-sm text-neutral-600">{brand.official_domain} · {brand.category || 'Uncategorized'} · {brand.is_active ? 'Active' : 'Inactive'}</p></div>{brand.is_active && <button className={button} onClick={async () => { await api.admin.deactivateBrand(brand.id); setRefresh(value => value + 1) }}>Deactivate</button>}</div>
        <p className="mt-2 text-xs text-neutral-600">Verification source: {brand.verification_source}</p>
        <details className="mt-3"><summary className="cursor-pointer text-sm text-neutral-900">Edit verified record</summary><form onSubmit={event => updateBrand(brand, event)} className="mt-3 grid gap-2 md:grid-cols-2">{[["brand_name", "Brand name", brand.brand_name], ["official_domain", "Official domain", brand.official_domain], ["legitimate_domains", "Authorized domains", (brand.legitimate_domains || []).join(', ')], ["category", "Category", brand.category || ''], ["verification_source", "Verification source", brand.verification_source]].map(([name, label, value]) => <label key={name} className="text-xs text-neutral-600">{label}<input name={name} required={name !== 'legitimate_domains' && name !== 'category'} defaultValue={value} className="mt-1 w-full rounded border border-neutral-300 px-2 py-1.5" /></label>)}<button className={`${button} justify-self-start`}>Update verified record</button></form></details>
      </article>)}
    </>}
    {page === 'users' && data.map(user => <article key={user.id} className={card}><div className="flex flex-wrap items-center justify-between gap-3"><div><b className="text-neutral-950">{user.full_name}</b><p className="mt-1 text-sm text-neutral-600">{user.email} · {user.role} · {user.reports_submitted} reports</p></div><button className={button} onClick={() => updateUser(user)}>{user.is_active ? 'Deactivate account' : 'Reactivate account'}</button></div></article>)}
    {(page === 'moderation' || page === 'reports') && data.map(report => <article key={report.id} className={card}>
      <div className="flex flex-wrap items-center justify-between gap-3"><h2 className="font-semibold text-neutral-950">{report.title}</h2><span className="text-xs text-neutral-600">{report.moderation_status} · {report.flag_count} flags</span></div>
      <p className="mt-2 break-all font-mono text-sm text-neutral-900">{displayIndicator(report.indicator)}</p><RiskAssessment risk={report.risk_assessment}/><p className="mt-2 text-sm text-neutral-600">{report.description}</p>
      {report.flags?.length > 0 && <div className="mt-3 rounded-xl border border-neutral-300 bg-neutral-100 p-3"><b className="text-xs text-neutral-900">Community flags</b>{report.flags.map((flag, index) => <p key={`${flag.reporter}-${index}`} className="mt-1 text-xs text-neutral-900">{flag.reporter}: {flag.reason || 'No reason supplied'}</p>)}</div>}
      <div className="mt-3 space-y-2">{report.analyses?.map((analysis, index) => <div key={`${analysis.provider}-${index}`} className="rounded-lg border border-neutral-300 p-3 text-xs text-neutral-900"><b>{analysis.provider}</b> · {analysis.status || analysis.provider_status} · {analysis.overall_classification?.replaceAll('_', ' ')} · malicious {analysis.malicious_count}, suspicious {analysis.suspicious_count}{analysis.is_mock && <span className="ml-2 text-neutral-900">mock evidence</span>}</div>)}</div>
      <div className="mt-4 flex flex-wrap gap-2"><button className={button} onClick={() => moderate(report, 'APPROVED')}>Approve with classification</button><button className={button} onClick={() => moderate(report, 'UNDER_REVIEW')}>Keep under review</button><button className={button} onClick={() => moderate(report, 'REJECTED')}>Reject</button><button className={`${button} text-neutral-900`} onClick={() => removeReport(report.id)}>Delete spam</button></div>
    </article>)}
    {(page === 'audit' || page === 'moderation' || page === 'reports' || page === 'users' || page === 'brands') && data.length === 0 && !error && <p className="text-neutral-600">No records found.</p>}
  </main>
}
