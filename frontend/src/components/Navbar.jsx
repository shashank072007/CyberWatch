import { Link, NavLink, useNavigate } from 'react-router-dom'
import dinosaurLogo from '../assets/cyberwatch-dinosaur.png'
import { useAuth } from '../context/useAuth'

export function Navbar() {
  const { isAuthenticated, isAdmin, logout } = useAuth()
  const navigate = useNavigate()
  const links = [['/scan', 'Scanner'], ['/reports', 'Warnings'], ['/submit-report', 'Report a threat']]
  if (isAuthenticated) links.push(['/dashboard', 'Dashboard'], ['/my-reports', 'Submissions'], ['/profile', 'Account'])
  if (isAdmin) links.push(['/admin', 'Administration'])
  return <header className="border-b border-neutral-200 bg-white">
    <nav aria-label="Main navigation" className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-3 px-5 py-4">
      <Link to="/" className="mr-auto flex items-center gap-1.5 text-xl font-semibold tracking-tight">
        <img src={dinosaurLogo} alt="" width={36} height={36} className="shrink-0" />
        CyberWatch
      </Link>
      <div className="order-last flex w-full flex-wrap gap-x-4 gap-y-2 text-sm md:order-none md:w-auto">
        {links.map(([path,label]) => <NavLink key={path} to={path} className={({isActive}) => isActive ? 'font-semibold underline underline-offset-4' : 'hover:underline'}>{label}</NavLink>)}
      </div>
      {isAuthenticated ? <button className="text-sm" onClick={async () => { await logout(); navigate('/') }}>Sign out</button> :
        <div className="flex items-center gap-3 text-sm"><Link to="/login">Sign in</Link><Link className="rounded-lg bg-black px-4 py-2 text-white" to="/register">Register</Link></div>}
    </nav>
  </header>
}
