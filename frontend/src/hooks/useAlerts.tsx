import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { API_URL, tokenStore } from '../services/api'
import type { AlertMessage, Detection, FileEvent, Incident, MonitoringStatus } from '../types/api'

interface AlertsCtx {
  connected: boolean
  liveEvents: FileEvent[]
  liveDetections: Detection[]
  liveIncidents: Incident[]
  monitoring: MonitoringStatus | null
  tick: number // increases on every message so pages can refresh
}
const Ctx = createContext<AlertsCtx>({
  connected: false, liveEvents: [], liveDetections: [], liveIncidents: [], monitoring: null, tick: 0,
})

export function AlertsProvider({ children }: { children: ReactNode }) {
  const [connected, setConnected] = useState(false)
  const [liveEvents, setEvents] = useState<FileEvent[]>([])
  const [liveDetections, setDetections] = useState<Detection[]>([])
  const [liveIncidents, setIncidents] = useState<Incident[]>([])
  const [monitoring, setMonitoring] = useState<MonitoringStatus | null>(null)
  const [tick, setTick] = useState(0)
  const retry = useRef<number | undefined>(undefined)

  useEffect(() => {
    let ws: WebSocket | null = null
    let closed = false
    const connect = () => {
      const token = tokenStore.get()
      if (!token || closed) return
      ws = new WebSocket(`${API_URL.replace(/^http/, 'ws')}/ws/alerts?token=${encodeURIComponent(token)}`)
      ws.onopen = () => setConnected(true)
      ws.onclose = () => { setConnected(false); if (!closed) retry.current = window.setTimeout(connect, 3000) }
      ws.onmessage = (m) => {
        const msg = JSON.parse(m.data) as AlertMessage
        if (msg.type === 'events') setEvents((p) => [...msg.items.slice().reverse(), ...p].slice(0, 100))
        if (msg.type === 'detection') setDetections((p) => [msg.data, ...p].slice(0, 50))
        if (msg.type === 'incident') setIncidents((p) => [msg.data, ...p.filter((i) => i.id !== msg.data.id)].slice(0, 50))
        if (msg.type === 'monitoring') setMonitoring(msg.data)
        setTick((t) => t + 1)
      }
    }
    connect()
    return () => { closed = true; window.clearTimeout(retry.current); ws?.close() }
  }, [])

  return <Ctx.Provider value={{ connected, liveEvents, liveDetections, liveIncidents, monitoring, tick }}>{children}</Ctx.Provider>
}

export const useAlerts = () => useContext(Ctx)
