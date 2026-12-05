import { Fingerprint, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { Button, Card, Empty, ErrorBox, fmtDateTime, Input, PageHeader, SeverityBadge, Spinner, StatusText, Success, TableWrap, Td, Th } from '../components/ui'
import { useAuth } from '../hooks/useAuth'
import { useLoad } from '../hooks/useLoad'
import { api, errorMessage } from '../services/api'
import type { IntegrityReport } from '../types/api'

export default function IntegrityChecker() {
  const { user } = useAuth()
  const [dir, setDir] = useState('demo')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [report, setReport] = useState<IntegrityReport | null>(null)
  const files = useLoad(() => api.integrityFiles({ limit: 100 }), [])
  const canRun = user?.role !== 'viewer'

  const run = async (fn: () => Promise<string>) => {
    setBusy(true); setMsg(null)
    try { setMsg({ ok: true, text: await fn() }); files.reload() }
    catch (e) { setMsg({ ok: false, text: errorMessage(e) }) }
    finally { setBusy(false) }
  }

  return (
    <>
      <PageHeader title="File Integrity Checker" subtitle="SHA-256 baselines detect content changes. A changed hash is not proof of ransomware." />
      <Card className="mb-6">
        <div className="flex flex-wrap items-end gap-4">
          <label className="text-xs text-slate-400">Folder (inside monitored_test_dir)
            <Input className="mt-1 block w-64" value={dir} onChange={(e) => setDir(e.target.value)} /></label>
          {canRun ? (<>
            <Button disabled={busy} className="flex items-center gap-2" onClick={() => run(async () => {
              const r = await api.baseline(dir.trim()); setReport(null); return `Baseline stored for ${r.files_hashed} file(s)`
            })}><Fingerprint size={15} />Create baseline</Button>
            <Button variant="ghost" disabled={busy} className="flex items-center gap-2" onClick={() => run(async () => {
              const r = await api.verify(dir.trim()); setReport(r)
              return r.findings.length ? `${r.findings.length} file(s) differ from baseline` : `All ${r.unchanged} checked file(s) match their baseline`
            })}><ShieldCheck size={15} />Verify now</Button>
          </>) : <span className="text-xs text-slate-500">Viewers can only see results.</span>}
        </div>
        {msg && <div className="mt-4">{msg.ok ? <Success message={msg.text} /> : <ErrorBox message={msg.text} />}</div>}
        {report && report.findings.length > 0 && (
          <div className="mt-4 rounded-lg border border-orange-500/40 bg-orange-500/10 p-4 text-sm text-orange-200">
            <p className="mb-2">{report.note}</p>
            {report.incident && <p>Incident created: <SeverityBadge severity={report.incident.severity} /> {report.incident.title}</p>}
          </div>)}
      </Card>

      <Card title="Tracked files">
        {files.loading ? <Spinner /> : files.error ? <ErrorBox message={files.error} /> :
          !files.data?.items.length ? <Empty text="No files tracked yet. Start monitoring or create a baseline." /> : (
            <TableWrap><table><thead><tr><Th>File</Th><Th>Status</Th><Th>Baseline SHA-256</Th><Th>Current SHA-256</Th><Th>Last checked</Th></tr></thead><tbody>
              {files.data.items.map((f) => (
                <tr key={f.id}><Td>{f.name}</Td><Td><StatusText value={f.status} /></Td>
                  <Td className="font-mono text-xs">{f.baseline_hash?.slice(0, 16) ?? '-'}</Td>
                  <Td className="font-mono text-xs">{f.current_hash?.slice(0, 16) ?? '-'}</Td>
                  <Td>{fmtDateTime(f.last_checked_at)}</Td></tr>))}
            </tbody></table></TableWrap>)}
      </Card>
    </>
  )
}
