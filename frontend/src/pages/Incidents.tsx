import { CheckCircle2, OctagonPause } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Button, Card, Empty, ErrorBox, fmtDateTime, PageHeader, SeverityBadge, Spinner, StatusText, TableWrap, Td, Th } from '../components/ui'
import { useAlerts } from '../hooks/useAlerts'
import { useAuth } from '../hooks/useAuth'
import { useLoad } from '../hooks/useLoad'
import { api, errorMessage } from '../services/api'
import type { Incident } from '../types/api'

const STATUSES = ['open', 'acknowledged', 'investigating', 'resolved', 'false_positive']

export default function Incidents() {
  const { user } = useAuth()
  const { tick } = useAlerts()
  const [status, setStatus] = useState('')
  const [sel, setSel] = useState<Incident | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const list = useLoad(() => api.incidents({ limit: 100, ...(status ? { status } : {}) }), [status], 10000)
  useEffect(() => { if (tick) list.reload() }, [tick]) // eslint-disable-line react-hooks/exhaustive-deps
  const canManage = user?.role !== 'viewer'

  const act = async (fn: () => Promise<Incident>) => {
    setErr(null)
    try { setSel(await fn()); list.reload() } catch (e) { setErr(errorMessage(e)) }
  }

  return (
    <>
      <PageHeader title="Incident Management" subtitle="Review, acknowledge and resolve security incidents"
        action={<select value={status} onChange={(e) => setStatus(e.target.value)} className="rounded-lg border border-line bg-navy px-3 py-2 text-sm">
          <option value="">All statuses</option>{STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}</select>} />
      <div className="grid gap-4 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          {list.loading ? <Spinner /> : list.error ? <ErrorBox message={list.error} /> :
            !list.data?.items.length ? <Empty text="No incidents match this filter" /> : (
              <TableWrap><table><thead><tr><Th>ID</Th><Th>Severity</Th><Th>Title</Th><Th>Method</Th><Th>Status</Th><Th>Time</Th></tr></thead><tbody>
                {list.data.items.map((i) => (
                  <tr key={i.id} onClick={() => setSel(i)} className={`cursor-pointer hover:bg-panel2 ${sel?.id === i.id ? 'bg-panel2' : ''}`}>
                    <Td>#{i.id}</Td><Td><SeverityBadge severity={i.severity} /></Td><Td>{i.title}</Td>
                    <Td>{i.detection_method}</Td><Td><StatusText value={i.status} /></Td><Td>{fmtDateTime(i.created_at)}</Td></tr>))}
              </tbody></table></TableWrap>)}
        </Card>
        <Card title={sel ? `Incident #${sel.id}` : 'Details'} className="lg:col-span-2">
          {!sel ? <Empty text="Select an incident" /> : (
            <div className="space-y-3 text-sm">
              <div className="flex items-center gap-2"><SeverityBadge severity={sel.severity} /><StatusText value={sel.status} /></div>
              <h3 className="text-base font-semibold text-white">{sel.title}</h3>
              <p className="whitespace-pre-line text-slate-300">{sel.description}</p>
              <p className="text-xs text-slate-500">Detected by: {sel.detection_method} · {fmtDateTime(sel.created_at)}</p>
              <p className="text-xs text-slate-500">Acknowledged by: {sel.acknowledged_by ?? 'nobody yet'} {sel.acknowledged_at && `· ${fmtDateTime(sel.acknowledged_at)}`}</p>
              {err && <ErrorBox message={err} />}
              {canManage ? (
                <div className="flex flex-wrap gap-2 pt-2">
                  {sel.status === 'open' && <Button className="flex items-center gap-2" onClick={() => act(() => api.updateIncident(sel.id, 'acknowledged'))}><CheckCircle2 size={15} />Acknowledge</Button>}
                  {['open', 'acknowledged'].includes(sel.status) && <Button variant="ghost" onClick={() => act(() => api.updateIncident(sel.id, 'investigating'))}>Investigate</Button>}
                  {sel.status !== 'resolved' && <Button variant="ghost" onClick={() => act(() => api.updateIncident(sel.id, 'resolved'))}>Resolve</Button>}
                  {sel.status !== 'false_positive' && <Button variant="ghost" onClick={() => act(() => api.updateIncident(sel.id, 'false_positive'))}>False positive</Button>}
                  <Button variant="danger" className="flex items-center gap-2" onClick={() => act(() => api.suspend(sel.id))}><OctagonPause size={15} />Suspend monitoring</Button>
                </div>) : <p className="text-xs text-slate-500">Viewers cannot change incidents.</p>}
              <p className="text-xs text-slate-500">Suspending only stops the file watcher. No files are changed or deleted.</p>
            </div>)}
        </Card>
      </div>
    </>
  )
}
