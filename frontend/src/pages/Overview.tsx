import { Activity, AlertOctagon, Files, ShieldAlert, Siren } from 'lucide-react'
import { useEffect } from 'react'
import { BarChart, DonutChart, TimelineChart } from '../components/charts'
import { baseName, Card, Empty, ErrorBox, fmtTime, PageHeader, SeverityBadge, Spinner, StatCard, StatusText, Td, TableWrap, Th } from '../components/ui'
import { useAlerts } from '../hooks/useAlerts'
import { useLoad } from '../hooks/useLoad'
import { api } from '../services/api'

export default function Overview() {
  const { tick } = useAlerts()
  const { data: s, error, loading, reload } = useLoad(api.stats, [], 10000)
  useEffect(() => { if (tick) reload() }, [tick, reload])

  if (loading) return <Spinner />
  if (error || !s) return <ErrorBox message={error ?? 'No data'} />

  const t = s.totals
  return (
    <>
      <PageHeader title="Overview" subtitle="Current security posture of the monitored test area" />
      <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-5">
        <StatCard label="Monitored files" value={t.monitored_files} icon={Files} tone="blue" />
        <StatCard label="Security events" value={t.security_events} icon={Activity} />
        <StatCard label="Suspicious activities" value={t.suspicious_activities} icon={ShieldAlert} tone="amber" />
        <StatCard label="Critical incidents" value={t.critical_incidents} icon={AlertOctagon} tone="red" />
        <StatCard label="Monitoring" icon={Siren} tone={s.monitoring.running ? 'teal' : 'amber'}
          value={<span className="text-lg">{s.monitoring.running ? 'Running' : 'Stopped'}</span>} />
      </div>

      <div className="mb-6 grid gap-4 lg:grid-cols-3">
        <Card title="Events per minute (last 30 min)" className="lg:col-span-2">
          <div className="h-60"><TimelineChart labels={s.events_timeline.map((p) => fmtTime(p.time).replace(/:\d\d /, ' '))} values={s.events_timeline.map((p) => p.count)} /></div>
        </Card>
        <Card title="Detections by severity">
          <div className="h-60">
            {s.ml_stats.windows_scored === 0 ? <Empty text="No analysed windows yet" /> :
              <DonutChart labels={['Low', 'Medium', 'High', 'Critical']}
                values={[s.severity_distribution.low, s.severity_distribution.medium, s.severity_distribution.high, s.severity_distribution.critical]}
                colors={['#2dd4bf', '#fbbf24', '#fb923c', '#ef4444']} />}
          </div>
        </Card>
      </div>

      <div className="mb-6 grid gap-4 lg:grid-cols-3">
        <Card title="Rule-based detections">
          <div className="h-48"><BarChart labels={s.rule_stats.map((r) => r.rule_id)} values={s.rule_stats.map((r) => r.count)} /></div>
        </Card>
        <Card title="Machine learning">
          <dl className="space-y-3 text-sm">
            <div className="flex justify-between"><dt className="text-slate-400">Windows scored</dt><dd>{s.ml_stats.windows_scored}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">Flagged as anomalous</dt><dd>{s.ml_stats.windows_flagged}</dd></div>
            <div className="flex justify-between"><dt className="text-slate-400">Average anomaly risk</dt><dd>{s.ml_stats.average_risk}/100</dd></div>
          </dl>
          <p className="mt-4 text-xs text-slate-500">Anomaly risk shows how unusual activity is. It is not a ransomware probability.</p>
        </Card>
        <Card title="File integrity (SHA-256)">
          <div className="h-48">
            <DonutChart labels={['Unchanged', 'Modified', 'Missing', 'No baseline']}
              values={[s.integrity.unchanged, s.integrity.modified, s.integrity.missing, s.integrity.baseline]}
              colors={['#2dd4bf', '#fb923c', '#ef4444', '#475569']} />
          </div>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Recent security events">
          {s.recent_events.length === 0 ? <Empty text="No events recorded yet" /> : (
            <TableWrap><table><thead><tr><Th>Time</Th><Th>Type</Th><Th>File</Th></tr></thead><tbody>
              {s.recent_events.map((e) => (
                <tr key={e.event_id}><Td>{fmtTime(e.timestamp)}</Td><Td>{e.event_type}</Td><Td>{baseName(e.file_path)}</Td></tr>
              ))}</tbody></table></TableWrap>)}
        </Card>
        <Card title="Incident history">
          {s.recent_incidents.length === 0 ? <Empty text="No incidents - all quiet" /> : (
            <TableWrap><table><thead><tr><Th>Severity</Th><Th>Title</Th><Th>Status</Th></tr></thead><tbody>
              {s.recent_incidents.map((i) => (
                <tr key={i.id}><Td><SeverityBadge severity={i.severity} /></Td><Td>{i.title}</Td><Td><StatusText value={i.status} /></Td></tr>
              ))}</tbody></table></TableWrap>)}
        </Card>
      </div>
    </>
  )
}
