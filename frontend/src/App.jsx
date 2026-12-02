import { displayIndicator } from './services/indicator'
import { RiskAssessment } from './components/RiskAssessment'
import { StatusBadge } from './components/StatusBadge'
import { useEffect, useState } from 'react'
import { BrowserRouter, Link, Route, Routes, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { AlertTriangle, Search, Shield } from 'lucide-react'
import { AuthProvider } from './context/AuthContext'
import { useAuth } from './context/useAuth'
import { api } from './services/api'
import { Navbar } from './components/Navbar'
import { Footer } from './components/Footer'
import { ProtectedRoute } from './components/ProtectedRoute'
import { LandingPage } from './pages/LandingPage'
import { LoginPage } from './pages/LoginPage'
import { RegisterPage } from './pages/RegisterPage'
import { UserDashboardPage } from './pages/UserDashboardPage'
import { AdminConsole } from './pages/AdminConsole'

const card = 'rounded-2xl border border-neutral-300 bg-white p-6'
const field = 'w-full rounded-xl border border-neutral-300 bg-white px-4 py-3 text-sm text-neutral-950 outline-none focus:border-neutral-300'
const button = 'rounded-xl bg-black text-white px-5 py-3 text-sm font-semibold hover:bg-neutral-800 disabled:opacity-50'

export function ScanPage() {
  const [params] = useSearchParams()
  const [indicator, setIndicator] = useState(params.get('indicator') || '')
  const [consent, setConsent] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [domainConsent, setDomainConsent] = useState(false)
  const [domainResult, setDomainResult] = useState(null)
  const [domainBusy, setDomainBusy] = useState(false)
  const [domainError, setDomainError] = useState('')
  const hasSession = Boolean(localStorage.getItem('cyberwatch_token'))
  const scan = async (event) => {
    event.preventDefault(); setError(''); setResult(null); setBusy(true)
    try { setResult(await api.analysis.scanUrl(indicator.trim(), consent)) }
    catch (e) { setError(e.response?.data?.detail || 'Analysis could not be completed.') }
    finally { setBusy(false) }
  }
  const checkDomain = async () => {
    setDomainError(''); setDomainResult(null); setDomainBusy(true)
    try { setDomainResult(await api.analysis.getDomainIntelligence(result.scan_assessment_id, domainConsent)) }
    catch (e) { setDomainError(e.response?.data?.detail || 'Domain intelligence is unavailable.') }
    finally { setDomainBusy(false) }
  }
  const downloadReport = async () => {
    setDomainError('')
    try {
      const blob = await api.analysis.downloadReport(result.scan_assessment_id)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url; link.download = `cyberwatch-assessment-${result.scan_assessment_id}.pdf`; link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (e) { setDomainError(e.response?.data?.detail || 'Sign in to download this private security report.') }
  }
  return <main className="mx-auto max-w-5xl space-y-6 px-4 py-10">
    <header><p className="text-xs font-semibold uppercase tracking-wider text-neutral-600">Threat intelligence</p><h1 className="mt-2 text-3xl font-bold text-neutral-950">Analyze an indicator</h1><p className="mt-2 text-neutral-600">CyberWatch sends the indicator as data to intelligence providers. It never opens the submitted URL.</p></header>
    <form className={`${card} space-y-4`} onSubmit={scan}><label className="block text-sm text-neutral-900" htmlFor="indicator">URL, domain, or public IP</label><input id="indicator" className={field} value={indicator} onChange={e => setIndicator(e.target.value)} maxLength={512} required placeholder="https://example.com/path"/><label className="flex items-start gap-3 text-sm text-neutral-900"><input className="mt-1 accent-neutral-800" type="checkbox" checked={consent} onChange={e => setConsent(e.target.checked)} required/><span>I consent to sharing this indicator with external threat intelligence providers for analysis.</span></label><button className={button} disabled={busy}>{busy ? 'Checking providers…' : 'Analyze indicator'}</button>{error && <p role="alert" className="text-sm text-neutral-900">{error}</p>}</form>
    {result && <section className={card} aria-live="polite"><p className="text-xs uppercase tracking-widest text-neutral-600">Provider conclusion: {result.overall_classification?.replaceAll('_',' ')}</p><h2 className="mt-2 text-xl font-semibold text-neutral-950">Risk assessment</h2><p className="mt-2 break-all font-mono text-sm text-neutral-900">{displayIndicator(result.normalized_indicator)}</p><RiskAssessment risk={result.risk_assessment} detailed /><div className="mt-4 rounded-lg border border-neutral-300 p-4"><p className="text-sm font-semibold text-neutral-900">URL-only phishing model</p><p className="mt-1 text-sm text-neutral-900">{result.ml_prediction?.status === 'PREDICTED' ? `${result.ml_prediction.classification}: ${Math.round(result.ml_prediction.confidence * 100)}% ${result.ml_prediction.confidence_type}` : result.ml_prediction?.message}</p></div>{result.brand_findings?.length > 0 && <div className="mt-4 rounded-lg border border-neutral-300 bg-neutral-100 p-4"><p className="text-sm font-semibold text-neutral-900">Potential brand impersonation leads</p>{result.brand_findings.map((item, index) => <p key={`${item.brand_name}-${index}`} className="mt-1 text-sm text-neutral-900">{item.brand_name} ({item.official_domain}): {Math.round(item.similarity * 100)}% similarity · suspected, review required.</p>)}</div>}<details className="mt-4"><summary className="cursor-pointer text-sm text-neutral-900">View URL feature values</summary><pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap rounded-lg bg-neutral-100 p-3 text-xs text-neutral-900">{JSON.stringify(result.url_features, null, 2)}</pre></details><p className="mt-3 text-sm text-neutral-700">{result.summary}</p><p className="mt-3 text-xs text-neutral-900">A lack of detections does not prove an indicator is safe.</p><div className="mt-5 grid gap-3 md:grid-cols-3">{result.providers.map(p => <article key={p.provider_name} className="rounded-lg border border-neutral-300 p-4"><div className="flex justify-between gap-3"><h3 className="font-semibold text-neutral-950">{p.provider_name}</h3><span className="text-xs text-neutral-600">{p.status.replaceAll('_',' ')}</span></div><p className="mt-2 text-sm text-neutral-600">{p.message}</p>{p.status === 'SUCCESS' && <p className="mt-2 text-xs text-neutral-600">Malicious: {p.malicious_count} · Suspicious: {p.suspicious_count} · Source score: {p.threat_score}</p>}</article>)}</div>{result.scan_assessment_id && (hasSession ? <div className="mt-5 space-y-3 border-t border-neutral-300 pt-4"><label className="flex items-start gap-2 text-sm text-neutral-900"><input type="checkbox" checked={domainConsent} onChange={e => setDomainConsent(e.target.checked)} /><span>I consent to passive DNS, RDAP and TLS metadata queries for this domain.</span></label><div className="flex flex-wrap gap-2"><button className={button} onClick={checkDomain} disabled={!domainConsent || domainBusy}>{domainBusy ? 'Checking domain details…' : 'Check domain reputation'}</button><button className="rounded-xl border border-neutral-300 px-4 py-2 text-sm font-semibold text-neutral-900" onClick={downloadReport}>Download security report (PDF)</button></div>{domainError && <p role="alert" className="text-sm text-neutral-900">{domainError}</p>}{domainResult && <article className="rounded-lg border border-neutral-300 bg-neutral-100 p-4"><h3 className="font-semibold text-neutral-900">Domain technical observations</h3><p className="mt-1 text-sm text-neutral-900">RDAP: {domainResult.rdap?.status} · DNS: {domainResult.dns?.status} · TLS: {domainResult.tls?.status}</p><p className="mt-1 text-xs text-neutral-600">{domainResult.interpretation || domainResult.reason}</p><details className="mt-2"><summary className="cursor-pointer text-sm text-neutral-900">View observation details</summary><pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap text-xs text-neutral-900">{JSON.stringify(domainResult, null, 2)}</pre></details></article>}</div> : <p className="mt-5 border-t border-neutral-300 pt-4 text-sm text-neutral-600">Sign in before scanning to store owner-only domain observations and download a private PDF report.</p>)}</section>}
  </main>
}

export function ReportsPage() {
  const [search, setSearch] = useState(''); const [data, setData] = useState({ items: [], total: 0 }); const [error, setError] = useState('')
  const load = async (query='') => { try { setData(await api.reports.list({ query: query || undefined })) } catch { setError('Community reports are unavailable right now.') } }
  useEffect(() => {
    let active = true
    api.reports.list().then(result => {
      if (active) setData(result)
    }).catch(() => {
      if (active) setError('Community reports are unavailable right now.')
    })
    return () => { active = false }
  }, [])
  return <main className="mx-auto max-w-6xl space-y-6 px-4 py-10"><header><p className="font-mono text-xs uppercase tracking-widest text-neutral-600">Community intelligence</p><h1 className="mt-2 text-3xl font-bold text-neutral-950">Verified community warnings</h1><p className="mt-2 text-neutral-600">Only approved and published reports appear here.</p></header><form className="flex gap-2" onSubmit={e => {e.preventDefault(); load(search)}}><input aria-label="Search reports" className={field} value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search indicators and reports"/><button className={button}><Search size={18}/></button></form>{error && <p role="alert" className="text-neutral-900">{error}</p>}<p className="text-sm text-neutral-600">{data.total} reports</p><div className="grid gap-4">{data.items.map(r=><Link key={r.id} to={`/reports/${r.id}`} className={`${card} hover:border-neutral-300`}><div className="flex flex-wrap items-center justify-between gap-3"><h2 className="font-semibold text-neutral-950">{r.title}</h2><StatusBadge status={r.community_classification}/></div><p className="mt-2 break-all font-mono text-sm text-neutral-900">{displayIndicator(r.indicator)}</p><RiskAssessment risk={r.risk_assessment}/><p className="mt-2 line-clamp-2 text-sm text-neutral-600">{r.description}</p></Link>)}</div>{!data.items.length && !error && <div className={card}><p className="text-neutral-600">No published reports found.</p></div>}</main>
}

export function ReportPage() {
  const { id } = useParams(); const { isAuthenticated } = useAuth(); const [report,setReport]=useState(null); const [error,setError]=useState(''); const [message,setMessage]=useState('')
  useEffect(()=>{api.reports.getById(id).then(setReport).catch(e=>setError(e.response?.data?.detail||'Report could not be loaded.'))},[id])
  const flag=async()=>{try{const data=await api.reports.flag(id);setMessage(data.message)}catch(e){setMessage(e.response?.data?.detail||'Could not flag report.')}}
  if(error)return <main className="mx-auto max-w-4xl px-4 py-10"><p role="alert" className="text-neutral-900">{error}</p></main>
  if(!report)return <main className="mx-auto max-w-4xl px-4 py-10 text-neutral-600">Loading report…</main>
  const assessmentId = report.analyses?.reduce((latest, item) => Math.max(latest, item.scan_assessment_id ?? 0), 0)
  const download = async () => {
    try {
      const pdf = await api.analysis.downloadReport(assessmentId)
      const url = URL.createObjectURL(pdf)
      const link = document.createElement('a')
      link.href = url
      link.download = `cyberwatch-assessment-${assessmentId}.pdf`
      link.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch {
      setMessage('The assessment PDF could not be downloaded.')
    }
  }
  return <main className="mx-auto max-w-4xl space-y-5 px-4 py-10"><Link to="/reports" className="text-sm text-neutral-900">← Community reports</Link><article className={card}><p className="text-xs uppercase tracking-widest text-neutral-900"><StatusBadge status={report.community_classification || report.moderation_status}/></p><h1 className="mt-2 text-3xl font-bold text-neutral-950">{report.title}</h1><p className="mt-4 break-all font-mono text-neutral-900">{displayIndicator(report.indicator)}</p><RiskAssessment risk={report.risk_assessment} detailed/><p className="mt-4 whitespace-pre-wrap text-neutral-900">{report.description}</p><p className="mt-4 text-xs text-neutral-600">Category: {report.threat_category} · Submitted by {report.submitted_by_name}</p>{report.analyses?.length>0&&<div className="mt-6 space-y-3"><h2 className="font-semibold text-neutral-950">Provider evidence</h2>{report.analyses.map(a=><div key={a.id} className="rounded-xl border border-neutral-300 p-4"><div className="flex justify-between text-sm"><b className="text-neutral-950">{a.provider}</b><span className="text-neutral-600">{a.provider_status}</span></div><p className="mt-2 text-sm text-neutral-600">{a.overall_classification.replaceAll('_',' ')} · {a.malicious_count} malicious · {a.suspicious_count} suspicious</p></div>)}</div>}{isAuthenticated&&<div className="mt-6 flex flex-wrap gap-4 border-t border-neutral-300 pt-4">{!!assessmentId && <button className="text-sm text-neutral-900" onClick={download}>Download attached assessment (PDF)</button>}<button className="text-sm text-neutral-900" onClick={flag}><AlertTriangle className="mr-2 inline" size={16}/>Flag this report</button>{message&&<p className="mt-2 text-sm text-neutral-900">{message}</p>}</div>}</article></main>
}

export function SubmitReportPage() {
  const navigate=useNavigate(); const [error,setError]=useState(''); const [busy,setBusy]=useState(false)
  const submit=async e=>{e.preventDefault();setBusy(true);setError('');const f=new FormData(e.currentTarget);try{const scan=f.get('analysis')==='on';const r=await api.reports.submit({indicator:f.get('indicator'),title:f.get('title'),description:f.get('description'),threat_category:f.get('category'),run_live_analysis:scan,consent_external_sharing:scan});navigate(`/reports/${r.id}`)}catch(err){setError(err.response?.data?.detail||'Report submission failed.')}finally{setBusy(false)}}
  return <main className="mx-auto max-w-3xl space-y-5 px-4 py-10"><h1 className="text-3xl font-bold text-neutral-950">Submit a threat report</h1><p className="text-neutral-600">Your report enters moderation before publication. Provider findings remain separate from the review decision.</p><form className={`${card} space-y-4`} onSubmit={submit}><label className="block text-sm">Indicator<input name="indicator" className={`${field} mt-2`} maxLength={512} required placeholder="https://suspicious.example/login"/></label><label className="block text-sm">Title<input name="title" className={`${field} mt-2`} minLength={5} maxLength={200} required/></label><label className="block text-sm">Details<textarea name="description" className={`${field} mt-2 min-h-32`} minLength={10} maxLength={3000} required/></label><label className="block text-sm">Category<select name="category" className={`${field} mt-2`}>{['PHISHING','MALWARE','SCAM','FAKE_JOB','RANSOMWARE','SUSPICIOUS','OTHER'].map(x=><option key={x}>{x}</option>)}</select></label><label className="flex gap-3 text-sm text-neutral-900"><input type="checkbox" name="analysis" className="accent-neutral-800"/>I consent to sharing this indicator with VirusTotal, URLhaus and AbuseIPDB for analysis</label>{error&&<p role="alert" className="text-neutral-900">{error}</p>}<button disabled={busy} className={button}>{busy?'Submitting…':'Submit for review'}</button></form></main>
}

export function MyReportsPage(){
  const [items,setItems]=useState([]);const [edit,setEdit]=useState(null);const [error,setError]=useState('');const [notice,setNotice]=useState('')
  const load=()=>api.user.getMyReports().then(setItems).catch(()=>setError('Your submissions could not be loaded.'))
  useEffect(()=>{load()},[])
  const save=async e=>{e.preventDefault();const f=new FormData(e.currentTarget);try{await api.reports.update(edit.id,{title:f.get('title'),description:f.get('description')});setEdit(null);setNotice('Report updated.');load()}catch(err){setError(err.response?.data?.detail||'Report update failed.')}}
  const remove=async id=>{if(!window.confirm('Delete this pending report?'))return;try{await api.reports.remove(id);setNotice('Pending report deleted.');load()}catch(err){setError(err.response?.data?.detail||'Report deletion failed.')}}
  return <main className="mx-auto max-w-5xl space-y-4 px-4 py-10"><h1 className="text-3xl font-bold text-neutral-950">My submissions</h1>{error&&<p role="alert" className="text-neutral-900">{error}</p>}{notice&&<p className="text-neutral-900">{notice}</p>}{items.map(r=><article key={r.id} className={card}><Link to={`/reports/${r.id}`}><b className="text-neutral-950">{r.title}</b><p className="mt-2 font-mono text-sm text-neutral-900">{displayIndicator(r.indicator)}</p><RiskAssessment risk={r.risk_assessment}/><p className="mt-2 text-xs text-neutral-600">{r.moderation_status} · {r.publication_status}</p></Link>{r.moderation_status==='PENDING'&&<div className="mt-4 flex gap-3"><button className="text-sm text-neutral-900" onClick={()=>setEdit(r)}>Edit pending report</button><button className="text-sm text-neutral-900" onClick={()=>remove(r.id)}>Delete pending report</button></div>}{edit?.id===r.id&&<form className="mt-4 space-y-3 border-t border-neutral-300 pt-4" onSubmit={save}><label className="block text-sm">Title<input name="title" defaultValue={r.title} required minLength={5} maxLength={200} className={`${field} mt-2`}/></label><label className="block text-sm">Description<textarea name="description" defaultValue={r.description} required minLength={10} maxLength={3000} className={`${field} mt-2 min-h-28`}/></label><button className={button}>Save report</button><button type="button" className="ml-3 text-sm text-neutral-900" onClick={()=>setEdit(null)}>Cancel</button></form>}</article>)}{!items.length&&!error&&<p className="text-neutral-600">No submissions yet.</p>}</main>
}

function ProfilePage(){const {user,refreshUser}=useAuth();const [notice,setNotice]=useState('');const [error,setError]=useState('');const save=async e=>{e.preventDefault();const f=new FormData(e.currentTarget);try{await api.user.updateProfile({full_name:f.get('full_name')||undefined,current_password:f.get('current_password')||undefined,new_password:f.get('new_password')||undefined});await refreshUser();setNotice('Profile updated.')}catch(err){setError(err.response?.data?.detail||'Profile update failed.')}};return <main className="mx-auto max-w-2xl space-y-5 px-4 py-10"><h1 className="text-3xl font-bold text-neutral-950">Account settings</h1><form className={`${card} space-y-4`} onSubmit={save}><label className="block text-sm">Full name<input name="full_name" className={`${field} mt-2`} defaultValue={user?.full_name} minLength={2} maxLength={120}/></label><p className="text-sm text-neutral-600">{user?.email}</p><label className="block text-sm">Current password<input name="current_password" className={`${field} mt-2`} type="password" autoComplete="current-password"/></label><label className="block text-sm">New password<input name="new_password" className={`${field} mt-2`} type="password" minLength={8} maxLength={72} autoComplete="new-password"/></label>{error&&<p role="alert" className="text-neutral-900">{error}</p>}{notice&&<p className="text-neutral-900">{notice}</p>}<button className={button}>Save changes</button></form></main>}

function AppShell(){return <><Navbar/><Routes><Route path="/" element={<LandingPage/>}/><Route path="/login" element={<LoginPage/>}/><Route path="/register" element={<RegisterPage/>}/><Route path="/scan" element={<ScanPage/>}/><Route path="/reports" element={<ReportsPage/>}/><Route path="/reports/:id" element={<ReportPage/>}/><Route path="/submit-report" element={<ProtectedRoute><SubmitReportPage/></ProtectedRoute>}/><Route path="/dashboard" element={<ProtectedRoute><UserDashboardPage/></ProtectedRoute>}/><Route path="/my-reports" element={<ProtectedRoute><MyReportsPage/></ProtectedRoute>}/><Route path="/profile" element={<ProtectedRoute><ProfilePage/></ProtectedRoute>}/><Route path="/admin/*" element={<ProtectedRoute requireAdmin><AdminConsole/></ProtectedRoute>}/><Route path="*" element={<main className="mx-auto max-w-4xl px-4 py-20 text-center"><Shield className="mx-auto text-neutral-600"/><h1 className="mt-4 text-2xl font-bold text-neutral-950">Page not found</h1><Link className="mt-4 inline-block text-neutral-900" to="/">Return home</Link></main>}/></Routes><Footer/></>}

export default function App(){return <BrowserRouter><AuthProvider><AppShell/></AuthProvider></BrowserRouter>}
