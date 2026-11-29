import { Link } from 'react-router-dom'

export function Footer() {
  return <footer className="mt-auto border-t border-neutral-200">
    <div className="mx-auto flex max-w-6xl flex-wrap justify-between gap-4 px-5 py-6 text-sm text-neutral-600">
      <span>CyberWatch</span><Link to="/submit-report" className="hover:underline">Submit a community report</Link>
    </div>
  </footer>
}
