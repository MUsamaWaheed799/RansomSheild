import { Download } from 'lucide-react'
import { useState } from 'react'
import { Button, Card, Empty, ErrorBox, PageHeader, Spinner } from '../components/ui'
import { useLoad } from '../hooks/useLoad'
import { api, errorMessage } from '../services/api'

export default function Reports() {
  const reports = useLoad(api.reports, [])
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState('')

  const download = async (format: string) => {
    setBusy(format); setErr(null)
    try { await api.downloadReport(format) } catch (e) { setErr(errorMessage(e)) } finally { setBusy('') }
  }

  return (
    <>
      <PageHeader title="Security Reports" subtitle="Download the current state of incidents and detections" />
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      {reports.loading ? <Spinner /> : !reports.data?.length ? <Empty text="No reports available" /> : reports.data.map((r) => (
        <Card key={r.id} title={r.name}>
          <p className="mb-4 text-sm text-slate-300">{r.description}</p>
          <div className="flex flex-wrap gap-3">
            {r.formats.map((f) => (
              <Button key={f} variant={f === 'html' ? 'primary' : 'ghost'} disabled={!!busy} onClick={() => download(f)} className="flex items-center gap-2">
                <Download size={15} />{busy === f ? 'Preparing…' : f.toUpperCase()}</Button>))}
          </div>
          <p className="mt-4 text-xs text-slate-500">Tip: open the HTML report and use your browser's Print → Save as PDF.</p>
        </Card>))}
    </>
  )
}
