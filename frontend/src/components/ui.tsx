import type { LucideIcon } from 'lucide-react'
import { AlertTriangle, Inbox, Loader2 } from 'lucide-react'
import type { ButtonHTMLAttributes, ReactNode } from 'react'
import type { Severity } from '../types/api'

const SEV: Record<string, string> = {
  low: 'bg-teal-500/15 text-teal-300 border-teal-500/40',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  critical: 'bg-red-500/20 text-red-300 border-red-500/50',
}

export const SeverityBadge = ({ severity }: { severity: Severity | string }) => (
  <span className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold uppercase ${SEV[severity] ?? SEV.low}`}>{severity}</span>
)

const STATUS: Record<string, string> = {
  open: 'text-red-300', acknowledged: 'text-amber-300', investigating: 'text-sky-300',
  resolved: 'text-teal-300', false_positive: 'text-slate-400',
  unchanged: 'text-teal-300', modified: 'text-orange-300', missing: 'text-red-300', baseline: 'text-slate-400',
}
export const StatusText = ({ value }: { value: string }) => (
  <span className={`text-sm font-medium ${STATUS[value] ?? 'text-slate-300'}`}>{value.replace('_', ' ')}</span>
)

export const Card = ({ title, action, children, className = '' }: { title?: string; action?: ReactNode; children: ReactNode; className?: string }) => (
  <section className={`rounded-xl border border-line bg-panel p-5 ${className}`}>
    {(title || action) && (
      <div className="mb-4 flex items-center justify-between gap-3">
        {title && <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-300">{title}</h2>}
        {action}
      </div>
    )}
    {children}
  </section>
)

export const StatCard = ({ label, value, icon: Icon, tone = 'teal' }: { label: string; value: ReactNode; icon: LucideIcon; tone?: 'teal' | 'blue' | 'amber' | 'red' }) => {
  const color = { teal: 'text-teal', blue: 'text-accent', amber: 'text-amber-300', red: 'text-red-400' }[tone]
  return (
    <div className="rounded-xl border border-line bg-panel p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs uppercase tracking-wide text-slate-400">{label}</span>
        <Icon size={18} className={color} />
      </div>
      <div className="mt-2 text-2xl font-semibold text-white">{value}</div>
    </div>
  )
}

export const Spinner = ({ label = 'Loading…' }: { label?: string }) => (
  <div className="flex items-center gap-2 py-8 text-sm text-slate-400"><Loader2 className="animate-spin" size={16} />{label}</div>
)
export const ErrorBox = ({ message }: { message: string }) => (
  <div className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
    <AlertTriangle size={16} className="mt-0.5 shrink-0" />{message}
  </div>
)
export const Success = ({ message }: { message: string }) => (
  <div className="rounded-lg border border-teal-500/40 bg-teal-500/10 p-3 text-sm text-teal-300">{message}</div>
)
export const Empty = ({ text }: { text: string }) => (
  <div className="flex flex-col items-center gap-2 py-8 text-sm text-slate-500"><Inbox size={28} />{text}</div>
)

type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'ghost' | 'danger' }
export const Button = ({ variant = 'primary', className = '', ...p }: BtnProps) => {
  const styles = {
    primary: 'bg-teal text-navy hover:bg-teal-300',
    ghost: 'border border-line text-slate-200 hover:bg-panel2',
    danger: 'bg-red-500/90 text-white hover:bg-red-500',
  }[variant]
  return <button {...p} className={`rounded-lg px-3 py-2 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${styles} ${className}`} />
}

export const Input = (p: React.InputHTMLAttributes<HTMLInputElement>) => (
  <input {...p} className={`rounded-lg border border-line bg-navy px-3 py-2 text-sm text-white outline-none focus:border-teal ${p.className ?? ''}`} />
)

export const Th = ({ children }: { children: ReactNode }) => (
  <th className="border-b border-line px-3 py-2 text-left text-xs font-semibold uppercase tracking-wide text-slate-400">{children}</th>
)
export const Td = ({ children, className = '' }: { children: ReactNode; className?: string }) => (
  <td className={`border-b border-line/60 px-3 py-2 text-sm text-slate-200 ${className}`}>{children}</td>
)
export const TableWrap = ({ children }: { children: ReactNode }) => <div className="overflow-x-auto">{children}</div>

export const PageHeader = ({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) => (
  <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 className="text-2xl font-semibold text-white">{title}</h1>
      {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
    </div>
    {action}
  </div>
)

export const fmtTime = (iso: string | null | undefined) =>
  iso ? new Date(iso.endsWith('Z') ? iso : iso + 'Z').toLocaleTimeString() : '-'
export const fmtDateTime = (iso: string | null | undefined) =>
  iso ? new Date(iso.endsWith('Z') ? iso : iso + 'Z').toLocaleString() : '-'
export const baseName = (p: string) => p.split(/[\\/]/).pop() ?? p

export const ScoreBar = ({ value }: { value: number }) => (
  <div className="flex items-center gap-2">
    <div className="h-1.5 w-16 rounded bg-navy"><div className="h-1.5 rounded bg-teal" style={{ width: `${Math.min(100, value)}%` }} /></div>
    <span className="w-8 text-xs text-slate-300">{value.toFixed(0)}</span>
  </div>
)
