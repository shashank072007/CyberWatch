import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

const { auth } = vi.hoisted(() => ({ auth: { login: vi.fn(), register: vi.fn() } }))
vi.mock('../context/useAuth', () => ({ useAuth: () => auth }))

import { LoginPage } from './LoginPage'
import { RegisterPage } from './RegisterPage'

describe('authentication forms', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })

  it('shows backend authentication errors and keeps the user on login', async () => {
    auth.login.mockRejectedValue({ response: { data: { detail: 'Incorrect email or password.' } } })
    const user = userEvent.setup()
    render(<MemoryRouter initialEntries={['/login']}><Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/dashboard" element={<p>Dashboard</p>} />
    </Routes></MemoryRouter>)
    await user.type(screen.getByPlaceholderText('analyst@cyberwatch.org'), 'member@example.org')
    await user.type(screen.getByPlaceholderText('••••••••••••'), 'wrong-password')
    await user.click(screen.getByRole('button', { name: /sign in to platform/i }))
    expect(await screen.findByText('Incorrect email or password.')).toBeTruthy()
    expect(screen.queryByText('Dashboard')).toBeNull()
  })

  it('navigates to the dashboard after a successful login', async () => {
    auth.login.mockResolvedValue({ role: 'USER' })
    const user = userEvent.setup()
    render(<MemoryRouter initialEntries={['/login']}><Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/dashboard" element={<p>Dashboard loaded</p>} />
    </Routes></MemoryRouter>)
    await user.type(screen.getByPlaceholderText('analyst@cyberwatch.org'), 'member@example.org')
    await user.type(screen.getByPlaceholderText('••••••••••••'), 'ValidPassword123!')
    await user.click(screen.getByRole('button', { name: /sign in to platform/i }))
    expect(await screen.findByText('Dashboard loaded')).toBeTruthy()
  })

  it('checks password confirmation and never presents a public admin role field', async () => {
    const user = userEvent.setup()
    render(<MemoryRouter><RegisterPage /></MemoryRouter>)
    await user.type(screen.getByPlaceholderText('Alex Morgan'), 'Test Member')
    await user.type(screen.getByPlaceholderText('alex.morgan@example.com'), 'new@example.org')
    await user.type(screen.getByPlaceholderText('Minimum 8 characters'), 'Password123!')
    await user.type(screen.getByPlaceholderText('Confirm your password'), 'Different123!')
    await user.click(screen.getByRole('button', { name: /complete registration/i }))
    expect(await screen.findByText('Passwords do not match.')).toBeTruthy()
    expect(auth.register).not.toHaveBeenCalled()
    expect(screen.queryByLabelText(/role|administrator/i)).toBeNull()
  })
})
