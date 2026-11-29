import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

const { api } = vi.hoisted(() => ({
  api: {
    analysis: { scanUrl: vi.fn(), getRecent: vi.fn(), getDomainIntelligence: vi.fn(), downloadReport: vi.fn() },
    reports: { list: vi.fn(), getById: vi.fn(), submit: vi.fn(), flag: vi.fn(), update: vi.fn(), remove: vi.fn() },
    admin: { getDashboard: vi.fn(), getSources: vi.fn(), getPendingQueue: vi.fn(), getReports: vi.fn(), getUsers: vi.fn(), getAuditLogs: vi.fn(), getBrands: vi.fn(), createBrand: vi.fn(), moderateReport: vi.fn(), deleteReport: vi.fn(), updateUserStatus: vi.fn() },
    user: { getMyReports: vi.fn(), updateProfile: vi.fn() },
  },
}))

vi.mock('./services/api', () => ({ api }))

import { ScanPage, ReportsPage, SubmitReportPage } from './App'
import { AdminConsole } from './pages/AdminConsole'

describe('CyberWatch application pages', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.analysis.scanUrl.mockResolvedValue({
      normalized_indicator: 'https://threat.example/login',
      overall_classification: 'POTENTIALLY_MALICIOUS',
      summary: 'Provider detections found.',
      scan_assessment_id: 11,
      risk_assessment: { score: 78, classification: 'HIGH', evidence_confidence: 'LIMITED', coverage: { available: 1, expected: 3 }, contributing_evidence: [] },
      ml_prediction: { status: 'NOT_CONFIGURED', message: 'No trained model artifact is installed.' },
      providers: [{ provider_name: 'VirusTotal test', status: 'SUCCESS', malicious_count: 4, suspicious_count: 0, threat_score: 90, message: 'Mock detection' }],
    })
    api.reports.list.mockResolvedValue({ items: [{ id: 3, title: 'Community alert', indicator: 'https://alert.example/', description: 'Published alert', community_classification: 'CONFIRMED_MALICIOUS' }], total: 1 })
    api.reports.submit.mockResolvedValue({ id: 12 })
    api.analysis.getDomainIntelligence.mockResolvedValue({ domain: 'threat.example', rdap: { status: 'OBSERVED' }, dns: { status: 'OBSERVED' }, tls: { status: 'OBSERVED' }, interpretation: 'Technical observations only.' })
    api.analysis.downloadReport.mockResolvedValue(new Blob(['pdf']))
    api.admin.getPendingQueue.mockResolvedValue([{ id: 8, title: 'Review item', indicator: 'https://review.example/', description: 'Review details', flag_count: 1, flags: [{ reporter: 'Member', reason: 'Incorrect classification' }], analyses: [{ provider: 'VirusTotal mock', status: 'SUCCESS', overall_classification: 'SUSPICIOUS', malicious_count: 1, suspicious_count: 2, is_mock: true }] }])
    api.admin.moderateReport.mockResolvedValue({ moderation_status: 'APPROVED' })
  })

  it('requires external sharing consent and renders provider statuses and results', async () => {
    const user = userEvent.setup()
    render(<MemoryRouter><ScanPage /></MemoryRouter>)
    await user.type(screen.getByLabelText(/URL, domain, or public IP/i), 'https://threat.example/login')
    await user.click(screen.getByRole('checkbox'))
    await user.click(screen.getByRole('button', { name: /analyze indicator/i }))
    expect(api.analysis.scanUrl).toHaveBeenCalledWith('https://threat.example/login', true)
    expect(await screen.findByText('Provider detections found.')).toBeTruthy()
    expect(screen.getByText(/VirusTotal test/)).toBeTruthy()
  })

  it('shows backend errors instead of hiding failed scans', async () => {
    api.analysis.scanUrl.mockRejectedValue({ response: { data: { detail: 'Consent is required.' } } })
    render(<MemoryRouter><ScanPage /></MemoryRouter>)
    fireEvent.change(screen.getByLabelText(/URL, domain, or public IP/i), { target: { value: 'https://example.org' } })
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.submit(screen.getByRole('button', { name: /analyze indicator/i }).closest('form'))
    expect((await screen.findByRole('alert')).textContent).toContain('Consent is required.')
  })

  it('shows explainable risk output and requires separate consent for domain lookups', async () => {
    localStorage.setItem('cyberwatch_token', 'test-session-token')
    const user = userEvent.setup()
    render(<MemoryRouter><ScanPage /></MemoryRouter>)
    await user.type(screen.getByLabelText(/URL, domain, or public IP/i), 'https://threat.example/path')
    await user.click(screen.getByRole('checkbox', { name: /consent to sharing/i }))
    await user.click(screen.getByRole('button', { name: /analyze indicator/i }))
    expect(await screen.findByText(/Risk score: 78\/100/)).toBeTruthy()
    const domainConsent = await screen.findByRole('checkbox', { name: /consent to passive DNS/i })
    expect(screen.getByRole('button', { name: /check domain reputation/i }).disabled).toBe(true)
    await user.click(domainConsent)
    await user.click(screen.getByRole('button', { name: /check domain reputation/i }))
    expect((await screen.findAllByText(/Technical observations only/)).length).toBeGreaterThan(0)
    expect(api.analysis.getDomainIntelligence).toHaveBeenCalledWith(11, true)
  })

  it('downloads a private PDF assessment report on request', async () => {
    localStorage.setItem('cyberwatch_token', 'test-session-token')
    const user = userEvent.setup()
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: vi.fn(() => 'blob:assessment') })
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() })
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    render(<MemoryRouter><ScanPage /></MemoryRouter>)
    await user.type(screen.getByLabelText(/URL, domain, or public IP/i), 'https://threat.example/path')
    await user.click(screen.getByRole('checkbox', { name: /consent to sharing/i }))
    await user.click(screen.getByRole('button', { name: /analyze indicator/i }))
    await screen.findByText(/Risk score: 78\/100/)
    await user.click(screen.getByRole('button', { name: /download security report/i }))
    expect(api.analysis.downloadReport).toHaveBeenCalledWith(11)
  })

  it('loads and searches only the community reports supplied by the API', async () => {
    const user = userEvent.setup()
    render(<MemoryRouter><ReportsPage /></MemoryRouter>)
    expect(await screen.findByText('Community alert')).toBeTruthy()
    await user.type(screen.getByRole('textbox', { name: 'Search reports' }), 'alert')
    await user.click(screen.getByRole('button'))
    await waitFor(() => expect(api.reports.list).toHaveBeenLastCalledWith({ query: 'alert' }))
  })

  it('submits a report without opting into external analysis by default', async () => {
    const user = userEvent.setup()
    render(<MemoryRouter initialEntries={['/submit-report']}><Routes>
      <Route path="/submit-report" element={<SubmitReportPage />} />
      <Route path="/reports/:id" element={<p>Report saved</p>} />
    </Routes></MemoryRouter>)
    await user.type(screen.getByRole('textbox', { name: 'Indicator' }), 'https://submitted.example/path')
    await user.type(screen.getByLabelText(/Title/i), 'Suspicious login page')
    await user.type(screen.getByLabelText(/Details/i), 'This page appears to collect account credentials.')
    await user.click(screen.getByRole('button', { name: /submit for review/i }))
    await screen.findByText('Report saved')
    expect(api.reports.submit).toHaveBeenCalledWith(expect.objectContaining({ run_live_analysis: false, consent_external_sharing: false }))
  })

  it('shows flag reasons and evidence in the admin moderation queue', async () => {
    const user = userEvent.setup()
    vi.stubGlobal('prompt', vi.fn(() => 'CONFIRMED_MALICIOUS'))
    render(<MemoryRouter initialEntries={['/admin/moderation']}><Routes>
      <Route path="/admin/*" element={<AdminConsole />} />
    </Routes></MemoryRouter>)
    expect(await screen.findByText(/Incorrect classification/)).toBeTruthy()
    expect(screen.getByText(/mock evidence/i)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: /approve with classification/i }))
    await waitFor(() => expect(api.admin.moderateReport).toHaveBeenCalledWith(8, expect.objectContaining({ moderation_status: 'APPROVED' })))
    vi.unstubAllGlobals()
  })

  it('loads administrator-verified brand records', async () => {
    api.admin.getBrands.mockResolvedValue({ items: [{ id: 4, brand_name: 'Verified Example', official_domain: 'example.org', category: 'Technology', is_active: true, verification_source: 'Official company page.' }] })
    render(<MemoryRouter initialEntries={['/admin/brands']}><Routes>
      <Route path="/admin/*" element={<AdminConsole />} />
    </Routes></MemoryRouter>)
    expect(await screen.findByText('Verified Example')).toBeTruthy()
    expect(screen.getByText(/Official company page/)).toBeTruthy()
  })
})
