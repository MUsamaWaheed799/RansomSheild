import {
  Activity, AlertTriangle, FileCheck2, FileText, LayoutDashboard, LogOut, Radar, ScanSearch, Settings, ShieldCheck, Siren,
} from 'lucide-react'
import { NavLink, Outlet } from 'react-router-dom'
import { AlertsProvider, useAlerts } from '../hooks/useAlerts'
import { useAuth } from '../hooks/useAuth'

const NAV = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/monitoring', label: 'Live Monitoring', icon: Activity },
  { to: '/detections', label: 'Detection Center', icon: ScanSearch },
  { to: '/alerts', label: 'Security Alerts', icon: Siren },
  { to: '/integrity', label: 'File Integrity', icon: FileCheck2 },
  { to: '/incidents', label: 'Incidents', icon: AlertTriangle },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
]

function Shell() {
  const { user, logout } = useAuth()
  const { connected } = useAlerts()
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-line bg-panel md:flex">
        <div className="flex items-center gap-2 px-5 py-5">
          <ShieldCheck className="text-teal" size={26} />
          <span className="text-lg font-semibold text-white">RansomShield</span>
        </div>
        <nav className="flex-1 space-y-1 px-3">
          {NAV.map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === '/'}
              className={({ isActive }) => `flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition ${isActive ? 'bg-teal/15 text-teal' : 'text-slate-300 hover:bg-panel2'}`}>
              <Icon size={17} />{label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-line p-4 text-sm">
          <div className="mb-2 flex items-center gap-2 text-xs text-slate-400">
            <Radar size={14} className={connected ? 'text-teal' : 'text-slate-500'} />
            {connected ? 'Live alerts connected' : 'Live alerts offline'}
          </div>
          <div className="text-slate-200">{user?.username}</div>
          <div className="mb-3 text-xs uppercase text-slate-500">{user?.role}</div>
          <button onClick={logout} className="flex items-center gap-2 text-slate-400 hover:text-white"><LogOut size={15} />Sign out</button>
        </div>
      </aside>
      <div className="min-w-0 flex-1">
        <nav className="flex gap-1 overflow-x-auto border-b border-line bg-panel p-2 md:hidden">
          {NAV.map(({ to, label }) => (
            <NavLink key={to} to={to} end={to === '/'}
              className={({ isActive }) => `whitespace-nowrap rounded px-3 py-1.5 text-xs ${isActive ? 'bg-teal/15 text-teal' : 'text-slate-300'}`}>{label}</NavLink>
          ))}
        </nav>
        <main className="mx-auto max-w-7xl p-5 md:p-8"><Outlet /></main>
      </div>
    </div>
  )
}

export default function Layout() {
  return <AlertsProvider><Shell /></AlertsProvider>
}
