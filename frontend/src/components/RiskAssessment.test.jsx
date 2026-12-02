import { render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { RiskAssessment } from './RiskAssessment'

it.each([
  ['LOW', 0, 'Low risk', 'green'], ['MODERATE', 38, 'Suspicious', 'amber'],
  ['HIGH', 90, 'High risk', 'red'], ['UNKNOWN', null, 'Inconclusive', 'neutral'],
])('renders accessible %s classification', (classification, score, label, color) => {
  const { container } = render(<RiskAssessment risk={{ classification, score }} detailed/>)
  expect(screen.getByText(new RegExp(label))).toBeTruthy()
  expect(container.firstChild.className).toContain('bg-' + color)
  expect(screen.getByText(score == null ? 'Score unavailable' : 'Risk score: ' + score + '/100')).toBeTruthy()
})

it('keeps historical classification visible', () => {
  render(<RiskAssessment risk={{ classification: 'ELEVATED', score: 50, algorithm_version: 'cyberwatch-evidence-v1' }}/>)
  expect(screen.getByText(/Historical assessment · ELEVATED/)).toBeTruthy()
})
