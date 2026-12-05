import { BellRing, Wifi, WifiOff } from 'lucide-react'
import { useEffect } from 'react'
import { Card, Empty, fmtDateTime, PageHeader, SeverityBadge, Spinner, StatusText } from '../components/ui'
import { useAlerts } from '../hooks/useAlerts'
import { useLoad } from '../hooks/useLoad'
import { api } from '../services/api'
import type { Incident } from '../types/api'

export default function SecurityAlerts() {
  const { connected, liveIncidents, tick } = useAlerts()
  const open = useLoad(() => api.incidents({ status: 'open', limit: 50 }), [], 10000)
  useEffect(() => { if (tick) open.reload() }, [tick]) // eslint-disable-line react-hooks/exhaustive-deps

  const items: Incident[] = open.data?.items ?? []
  const critical = items.filter((i) => i.severity === 'critical').length

  return (
    <>
      <PageHeader title="Security Alerts" subtitle="Open incidents and real-time alert stream"
        action={<span className={`flex items-center gap-2 text-sm ${connected ? 'text-teal' : 'text-slate-500'}`}>
          {connected ? <Wifi size={16} /> : <WifiOff size={16} />}{connected ? 'Live' : 'Reconnecting…'}</span>} />
      {critical > 0 && (
        <div className="mb-6 flex items-center gap-3 rounded-xl border border-red-500/50 bg-red-500/10 p-4 text-red-200">
          <BellRing /> <b>{critical}</b> critical incident{critical > 1 ? 's are' : ' is'} awaiting review.
        </div>)}
      <Card title="Open incidents" className="mb-6">
        {open.loading ? <Spinner /> : items.length === 0 ? <Empty text="No open incidents" /> : (
          <ul className="divide-y divide-line">{items.map((i) => (
            <li key={i.id} className="flex flex-wrap items-center gap-3 py-3">
              <SeverityBadge severity={i.severity} /><span className="font-medium text-white">{i.title}</span>
              <span className="text-xs text-slate-500">via {i.detection_method}</span>
              <span className="ml-auto text-xs text-slate-400">{fmtDateTime(i.created_at)}</span></li>))}</ul>)}
      </Card>
      <Card title="Real-time stream (this session)">
        {liveIncidents.length === 0 ? <Empty text="Waiting for alerts…" /> : (
          <ul className="space-y-2 text-sm">{liveIncidents.map((i) => (
            <li key={`${i.id}-${i.updated_at}`} className="flex items-center gap-3">
              <SeverityBadge severity={i.severity} /><span>{i.title}</span><StatusText value={i.status} /></li>))}</ul>)}
      </Card>
    </>
  )
}
