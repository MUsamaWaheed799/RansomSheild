import { ChevronDown, ChevronRight } from 'lucide-react'
import { Fragment, useEffect, useState } from 'react'
import { Card, Empty, ErrorBox, fmtDateTime, PageHeader, ScoreBar, SeverityBadge, Spinner, TableWrap, Td, Th } from '../components/ui'
import { useAlerts } from '../hooks/useAlerts'
import { useLoad } from '../hooks/useLoad'
import { api } from '../services/api'

export default function DetectionCenter() {
  const { tick } = useAlerts()
  const [open, setOpen] = useState<number | null>(null)
  const list = useLoad(() => api.detections({ limit: 50 }), [], 10000)
  const ml = useLoad(api.mlInfo, [])
  useEffect(() => { if (tick) list.reload() }, [tick]) // eslint-disable-line react-hooks/exhaustive-deps

  const m = ml.data?.metrics
  return (
    <>
      <PageHeader title="Detection Center" subtitle="Rule-based, machine learning and integrity findings per analysis window" />
      <Card title="Analysed windows" className="mb-6">
        {list.loading ? <Spinner /> : list.error ? <ErrorBox message={list.error} /> :
          !list.data?.items.length ? <Empty text="No detections yet. They appear after monitored activity is analysed." /> : (
            <TableWrap><table><thead><tr><Th>{''}</Th><Th>Time</Th><Th>Rule</Th><Th>ML</Th><Th>Integrity</Th><Th>Final</Th><Th>Severity</Th></tr></thead><tbody>
              {list.data.items.map((d) => (
                <Fragment key={d.id}>
                  <tr className="cursor-pointer hover:bg-panel2" onClick={() => setOpen(open === d.id ? null : d.id)}>
                    <Td>{open === d.id ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</Td>
                    <Td>{fmtDateTime(d.created_at)}</Td><Td><ScoreBar value={d.rule_score} /></Td>
                    <Td><ScoreBar value={d.ml_score} /></Td><Td><ScoreBar value={d.integrity_score} /></Td>
                    <Td className="font-semibold">{d.final_score.toFixed(0)}</Td><Td><SeverityBadge severity={d.severity} /></Td>
                  </tr>
                  {open === d.id && (
                    <tr><td colSpan={7} className="bg-navy/60 p-4">
                      <p className="mb-3 whitespace-pre-line text-sm text-slate-300">{d.explanation}</p>
                      {d.triggered_rules.length > 0 ? (
                        <ul className="space-y-1 text-sm">{d.triggered_rules.map((r) => (
                          <li key={r.rule_id} className="flex items-center gap-2">
                            <SeverityBadge severity={r.severity} /><span className="font-mono text-xs text-slate-400">{r.rule_id}</span>
                            <span className="text-white">{r.name}</span><span className="text-slate-400">- {r.description}</span></li>))}</ul>
                      ) : <p className="text-xs text-slate-500">No rules triggered.</p>}
                    </td></tr>)}
                </Fragment>))}
            </tbody></table></TableWrap>)}
      </Card>

      <Card title="Machine learning model (Isolation Forest)">
        {ml.loading ? <Spinner /> : !m ? <Empty text="Model has not been trained yet." /> : (<>
          <p className="mb-4 text-sm text-amber-200/90">{ml.data?.disclaimer}</p>
          <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-5 text-sm">
            {[['Precision', m.precision], ['Recall', m.recall], ['F1-score', m.f1], ['False-positive rate', m.false_positive_rate], ['ROC AUC', m.roc_auc]].map(([k, v]) => (
              <div key={k as string} className="rounded-lg bg-navy p-3"><div className="text-xs text-slate-400">{k}</div><div className="text-lg text-white">{(v as number).toFixed(3)}</div></div>))}
          </div>
          <div className="grid gap-6 md:grid-cols-2">
            <div><h3 className="mb-2 text-xs uppercase text-slate-400">Confusion matrix (test set, {m.test_windows} windows)</h3>
              <table className="text-sm"><tbody>
                <tr><Td>&nbsp;</Td><Td>Predicted normal</Td><Td>Predicted suspicious</Td></tr>
                <tr><Td>Actual normal</Td><Td>{m.confusion_matrix.tn}</Td><Td>{m.confusion_matrix.fp}</Td></tr>
                <tr><Td>Actual suspicious</Td><Td>{m.confusion_matrix.fn}</Td><Td>{m.confusion_matrix.tp}</Td></tr>
              </tbody></table></div>
            <div><h3 className="mb-2 text-xs uppercase text-slate-400">Recall by simulated scenario</h3>
              <ul className="space-y-1 text-sm">{Object.entries(m.recall_by_suspicious_scenario).map(([k, v]) => (
                <li key={k} className="flex justify-between"><span className="text-slate-300">{k.replace('_', ' ')}</span><span>{(v * 100).toFixed(1)}%</span></li>))}</ul></div>
          </div>
          <p className="mt-4 text-xs text-slate-500">{m.data_note}</p>
        </>)}
      </Card>
    </>
  )
}
