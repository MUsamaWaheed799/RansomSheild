import { Navigate, Route, Routes } from 'react-router-dom'
import Layout from './components/Layout'
import { Spinner } from './components/ui'
import { useAuth } from './hooks/useAuth'
import DetectionCenter from './pages/DetectionCenter'
import Incidents from './pages/Incidents'
import IntegrityChecker from './pages/IntegrityChecker'
import LiveMonitoring from './pages/LiveMonitoring'
import Login from './pages/Login'
import Overview from './pages/Overview'
import Reports from './pages/Reports'
import SecurityAlerts from './pages/SecurityAlerts'
import SettingsPage from './pages/SettingsPage'

function Protected() {
  const { user, loading } = useAuth()
  if (loading) return <div className="p-8"><Spinner /></div>
  return user ? <Layout /> : <Navigate to="/login" replace />
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<Protected />}>
        <Route path="/" element={<Overview />} />
        <Route path="/monitoring" element={<LiveMonitoring />} />
        <Route path="/detections" element={<DetectionCenter />} />
        <Route path="/alerts" element={<SecurityAlerts />} />
        <Route path="/integrity" element={<IntegrityChecker />} />
        <Route path="/incidents" element={<Incidents />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
