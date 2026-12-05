import { Loader2, ShieldCheck } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Navigate } from 'react-router-dom'
import { Button, ErrorBox, Input } from '../components/ui'
import { useAuth } from '../hooks/useAuth'
import { errorMessage } from '../services/api'

export default function Login() {
  const { user, login } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (user) return <Navigate to="/" replace />

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setError(null)
    try { await login(username.trim(), password) }
    catch (err) { setError(errorMessage(err)) }
    finally { setBusy(false) }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-xl border border-line bg-panel p-8 shadow-xl">
        <div className="flex items-center gap-3">
          <ShieldCheck className="text-teal" size={34} />
          <div><h1 className="text-xl font-semibold text-white">RansomShield</h1>
            <p className="text-xs text-slate-400">Ransomware activity monitoring</p></div>
        </div>
        {error && <ErrorBox message={error} />}
        <label className="block text-sm text-slate-300">Username
          <Input className="mt-1 w-full" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus required />
        </label>
        <label className="block text-sm text-slate-300">Password
          <Input className="mt-1 w-full" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </label>
        <Button type="submit" disabled={busy} className="flex w-full items-center justify-center gap-2">
          {busy && <Loader2 className="animate-spin" size={16} />}Sign in
        </Button>
      </form>
    </div>
  )
}
