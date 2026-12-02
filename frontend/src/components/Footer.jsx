import { Link } from 'react-router-dom'
import dinosaurLogo from '../assets/cyberwatch-dinosaur.png'

export function Footer() {
  return <footer className="mt-auto border-t border-neutral-200">
    <div className="mx-auto flex max-w-6xl flex-wrap justify-between gap-4 px-5 py-6 text-sm text-neutral-600">
      <Link to="/" className="inline-flex items-center gap-1.5 hover:underline">
        <img src={dinosaurLogo} alt="" width={24} height={24} />
        CyberWatch
      </Link>
      <Link to="/submit-report" className="hover:underline">Submit a community report</Link>
    </div>
  </footer>
}
