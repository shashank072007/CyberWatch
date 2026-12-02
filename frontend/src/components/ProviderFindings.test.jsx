import { render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { ProviderFindings } from './ProviderFindings'

it('highlights real engine counts and makes the lookup scope explicit', () => {
  render(<ProviderFindings providers={[{
    provider_name: 'VirusTotal v3', status: 'SUCCESS', overall_classification: 'SUSPICIOUS',
    malicious_count: 4, suspicious_count: 2, threat_details: { scope: 'HOSTNAME' },
  }]}/>)
  expect(screen.getByText('Hostname only')).toBeTruthy()
  expect(screen.getByText('4 malicious engines').className).toContain('bg-red-50')
  expect(screen.getByText('2 suspicious engines').className).toContain('bg-amber-50')
})

it('does not show zero votes when a lookup was rate-limited', () => {
  render(<ProviderFindings providers={[{
    provider_name: 'VirusTotal v3', status: 'RATE_LIMITED', overall_classification: 'INCONCLUSIVE',
  }]}/>)
  expect(screen.getByText('RATE LIMITED')).toBeTruthy()
  expect(screen.queryByText('0 malicious engines')).toBeNull()
})
