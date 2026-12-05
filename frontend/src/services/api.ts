import axios from 'axios'
import type {
  DashboardStats, Detection, FileEvent, Incident, IntegrityFile, IntegrityReport, MlInfo,
  MonitoringStatus, Page, ReportInfo, SettingItem, User,
} from '../types/api'

export const API_URL: string = import.meta.env.VITE_API_URL ?? 'http://localhost:8000'
const TOKEN_KEY = 'rs_token'

export const tokenStore = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
}

const http = axios.create({ baseURL: API_URL, timeout: 15000 })

http.interceptors.request.use((cfg) => {
  const t = tokenStore.get()
  if (t) cfg.headers.Authorization = `Bearer ${t}`
  return cfg
})
http.interceptors.response.use(
  (r) => r,
  (err) => {
    if (err.response?.status === 401 && !String(err.config?.url).includes('/auth/login')) {
      tokenStore.clear()
      window.location.href = '/login'
    }
    return Promise.reject(err)
  },
)

export function errorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const d = err.response?.data?.detail
    if (typeof d === 'string') return d
    if (Array.isArray(d)) return d.map((x) => x.msg).join('; ')
    if (!err.response) return 'Cannot reach the backend. Is it running on ' + API_URL + '?'
  }
  return err instanceof Error ? err.message : 'Unexpected error'
}

const get = <T,>(url: string, params?: object) => http.get<T>(url, { params }).then((r) => r.data)
const post = <T,>(url: string, body?: object) => http.post<T>(url, body).then((r) => r.data)

export const api = {
  login: (username: string, password: string) =>
    post<{ access_token: string; user: User }>('/api/auth/login', { username, password }),
  me: () => get<User>('/api/auth/me'),
  stats: () => get<DashboardStats>('/api/dashboard/stats'),
  status: () => get<MonitoringStatus>('/api/monitoring/status'),
  startMonitoring: (directory: string) => post<MonitoringStatus>('/api/monitoring/start', { directory }),
  stopMonitoring: () => post<MonitoringStatus>('/api/monitoring/stop'),
  events: (params?: object) => get<Page<FileEvent>>('/api/events', params),
  detections: (params?: object) => get<Page<Detection>>('/api/detections', params),
  analyzeNow: () => post<{ detection: Detection | null; incident: Incident | null }>('/api/detections/analyze-now'),
  mlInfo: () => get<MlInfo>('/api/detections/ml/info'),
  incidents: (params?: object) => get<Page<Incident>>('/api/incidents', params),
  updateIncident: (id: number, status: string) => http.patch<Incident>(`/api/incidents/${id}`, { status }).then((r) => r.data),
  suspend: (id: number) => post<Incident>(`/api/incidents/${id}/suspend-monitoring`),
  baseline: (directory: string) => post<{ files_hashed: number; files_skipped: number }>('/api/integrity/baseline', { directory }),
  verify: (directory: string) => post<IntegrityReport>('/api/integrity/verify', { directory }),
  integrityFiles: (params?: object) => get<Page<IntegrityFile>>('/api/integrity/files', params),
  reports: () => get<ReportInfo[]>('/api/reports'),
  settings: () => get<{ authorized_root: string; settings: SettingItem[] }>('/api/settings'),
  saveSettings: (values: Record<string, string>) =>
    http.put<{ authorized_root: string; settings: SettingItem[] }>('/api/settings', { values }).then((r) => r.data),
  users: () => get<User[]>('/api/users'),
  createUser: (u: { username: string; email: string; password: string; role: string }) => post<User>('/api/users', u),
  async downloadReport(format: string) {
    const res = await http.get(`/api/reports/security`, { params: { format }, responseType: 'blob' })
    const url = URL.createObjectURL(res.data)
    const a = document.createElement('a')
    a.href = url
    a.download = `ransomshield-report.${format}`
    a.click()
    URL.revokeObjectURL(url)
  },
}
