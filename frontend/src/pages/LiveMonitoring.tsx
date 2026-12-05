import { Play, ScanSearch, Square } from 'lucide-react'
import { useEffect, useState } from 'react'
import { baseName, Button, Card, Empty, ErrorBox, fmtTime, Input, PageHeader, Spinner, Success, TableWrap, Td, Th } from '../components/ui'
import { useAlerts } from '../hooks/useAlerts'
import { useAuth } from '../hooks/useAuth'
import { useLoad } from '../hooks/useLoad'
import { api, errorMessage } from '../services/api'
import type { FileEvent } from '../types/api'

const COLORS: Record<string, string> = { created: 'text-teal-300', modified: 'text-sky-300', deleted: 'text-red-300', renamed: 'text-amber-300' }

export default function LiveMonitoring() {
  const { user } = useAuth()
  const { liveEvents, tick, monitoring } = useAlerts()
  const status = useLoad(api.status, [], 5000)
  const recent = useLoad(() => api.events({ limit: 30 }), [])
  const [dir, setDir] = useState('demo')
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const canControl = user?.role !== 'viewer'

  useEffect(() => { if (tick) status.reload() }, [tick]) // eslint-disable-line react-hooks/exhaustive-deps

  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true); setMsg(null)
    try { await fn(); setMsg({ ok: true, text: ok }); status.reload(); recent.reload() }
    catch (e) { setMsg({ ok: false, text: errorMessage(e) }) }
    finally { setBusy(false) }
  }

  const s = monitoring ?? status.data
  const feed: FileEvent[] = liveEvents.length ? liveEvents : (recent.data?.items ?? [])

  return (
    <>
      <PageHeader title="Live File Monitoring" subtitle="Watches a folder inside the authorized test area only" />
      <Card className="mb-6">
        {status.loading ? <Spinner /> : (
          <div className="flex flex-wrap items-end gap-4">
            <div className="flex items-center gap-2">
              <span className={`h-3 w-3 rounded-full ${s?.running ? 'animate-pulse bg-teal' : 'bg-slate-600'}`} />
              <span className="text-sm text-white">{s?.running ? 'Monitoring active' : 'Monitoring stopped'}</span>
            </div>
            <label className="text-xs text-slate-400">Folder (inside monitored_test_dir)
              <Input className="mt-1 block w-64" value={dir} onChange={(e) => setDir(e.target.value)} disabled={!!s?.running} />
            </label>
            {canControl ? (<>
              <Button disabled={busy || !!s?.running} onClick={() => run(() => api.startMonitoring(dir.trim()), 'Monitoring started')} className="flex items-center gap-2"><Play size={15} />Start</Button>
              <Button variant="ghost" disabled={busy || !s?.running} onClick={() => run(api.stopMonitoring, 'Monitoring stopped')} className="flex items-center gap-2"><Square size={15} />Stop</Button>
              <Button variant="ghost" disabled={busy || !s?.running} onClick={() => run(api.analyzeNow, 'Analysis finished - see Detection Center')} className="flex items-center gap-2"><ScanSearch size={15} />Analyze now</Button>
            </>) : <span className="text-xs text-slate-500">Viewers cannot control monitoring.</span>}
          </div>
        )}
        {msg && <div className="mt-4">{msg.ok ? <Success message={msg.text} /> : <ErrorBox message={msg.text} />}</div>}
        {s?.running && (
          <div className="mt-4 grid grid-cols-2 gap-4 text-sm md:grid-cols-4">
            <div><div className="text-xs text-slate-400">Session</div>{s.session_id}</div>
            <div><div className="text-xs text-slate-400">Files watched</div>{s.monitored_files}</div>
            <div><div className="text-xs text-slate-400">Events captured</div>{s.events_captured}</div>
            <div><div className="text-xs text-slate-400">Started by</div>{s.started_by}</div>
          </div>
        )}
      </Card>

      <Card title="Live event feed">
        {feed.length === 0 ? <Empty text="No events yet. Start monitoring, then change files in the monitored folder (or run the simulator)." /> : (
          <TableWrap><table><thead><tr><Th>Time</Th><Th>Event</Th><Th>File</Th><Th>Renamed to</Th></tr></thead><tbody>
            {feed.map((e) => (
              <tr key={e.event_id}><Td>{fmtTime(e.timestamp)}</Td>
                <Td className={COLORS[e.event_type]}>{e.event_type}</Td><Td>{baseName(e.file_path)}</Td>
                <Td>{e.dest_path ? baseName(e.dest_path) : '-'}</Td></tr>))}
          </tbody></table></TableWrap>)}
      </Card>
    </>
  )
}
