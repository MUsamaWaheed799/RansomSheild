export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type Role = 'admin' | 'analyst' | 'viewer'

export interface User { id: number; username: string; email: string; role: Role; is_active: boolean }
export interface MonitoringStatus {
  running: boolean; session_id: string | null; directory: string | null
  started_at: string | null; started_by: string | null; events_captured: number; monitored_files: number
}
export interface FileEvent {
  id?: number; event_id: string; session_id: string; file_path: string
  dest_path: string | null; event_type: string; timestamp: string
}
export interface RuleHit {
  rule_id: string; name: string; description: string; risk_score: number
  severity: Severity; detected_at: string; observed: number; threshold: number
}
export interface Detection {
  id: number; session_id: string; window_start: string | null; window_end: string | null
  rule_score: number; ml_score: number; ml_raw_score: number | null; integrity_score: number
  final_score: number; severity: Severity; triggered_rules: RuleHit[]; explanation: string; created_at: string
}
export interface Incident {
  id: number; detection_id: number | null; title: string; description: string; severity: Severity
  detection_method: string; status: string; acknowledged_by: string | null
  acknowledged_at: string | null; created_at: string; updated_at: string
}
export interface Page<T> { total: number; limit: number; offset: number; items: T[] }
export interface DashboardStats {
  monitoring: MonitoringStatus
  totals: { monitored_files: number; security_events: number; suspicious_activities: number; critical_incidents: number; open_incidents: number }
  severity_distribution: Record<Severity, number>
  rule_stats: { rule_id: string; name: string; count: number }[]
  ml_stats: { windows_scored: number; windows_flagged: number; average_risk: number }
  integrity: Record<string, number>
  events_timeline: { time: string; count: number }[]
  recent_events: FileEvent[]
  recent_incidents: Incident[]
}
export interface MlInfo {
  available: boolean; feature_names: string[]; disclaimer: string
  metrics: null | {
    precision: number; recall: number; f1: number; false_positive_rate: number; roc_auc: number
    test_windows: number; train_windows: number; validation_windows: number; data_note: string
    confusion_matrix: { tn: number; fp: number; fn: number; tp: number }
    recall_by_suspicious_scenario: Record<string, number>
  }
}
export interface IntegrityFile {
  id: number; path: string; name: string; status: string; size_bytes: number
  baseline_hash: string | null; current_hash: string | null; last_checked_at: string | null
}
export interface IntegrityReport {
  directory: string; checked: number; unchanged: number; without_baseline: number
  findings: { path: string; status: string; baseline_hash: string | null; current_hash: string | null }[]
  note: string; detection_id: number | null; incident: Incident | null
}
export interface SettingItem { key: string; value: string; description: string }
export interface ReportInfo { id: string; name: string; description: string; formats: string[]; url: string }
export type AlertMessage =
  | { type: 'events'; items: FileEvent[] }
  | { type: 'detection'; data: Detection }
  | { type: 'incident'; data: Incident }
  | { type: 'monitoring'; data: MonitoringStatus }
