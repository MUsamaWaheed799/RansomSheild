import { useEffect, useState, type FormEvent } from 'react'
import { Button, Card, ErrorBox, Input, PageHeader, Spinner, Success, TableWrap, Td, Th } from '../components/ui'
import { useAuth } from '../hooks/useAuth'
import { useLoad } from '../hooks/useLoad'
import { api, errorMessage } from '../services/api'

export default function SettingsPage() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const settings = useLoad(api.settings, [])
  const users = useLoad(() => (isAdmin ? api.users() : Promise.resolve([])), [isAdmin])
  const [draft, setDraft] = useState<Record<string, string>>({})
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [nu, setNu] = useState({ username: '', email: '', password: '', role: 'analyst' })

  useEffect(() => {
    if (settings.data) setDraft(Object.fromEntries(settings.data.settings.map((s) => [s.key, s.value])))
  }, [settings.data])

  const save = async (e: FormEvent) => {
    e.preventDefault(); setMsg(null)
    try { await api.saveSettings(draft); setMsg({ ok: true, text: 'Settings saved. They apply to the next analysis window.' }); settings.reload() }
    catch (err) { setMsg({ ok: false, text: errorMessage(err) }) }
  }
  const addUser = async (e: FormEvent) => {
    e.preventDefault(); setMsg(null)
    try { await api.createUser(nu); setMsg({ ok: true, text: `User ${nu.username} created` }); setNu({ ...nu, username: '', email: '', password: '' }); users.reload() }
    catch (err) { setMsg({ ok: false, text: errorMessage(err) }) }
  }

  if (settings.loading) return <Spinner />
  return (
    <>
      <PageHeader title="System Settings" subtitle="Detection thresholds, risk weights and response options" />
      {msg && <div className="mb-4">{msg.ok ? <Success message={msg.text} /> : <ErrorBox message={msg.text} />}</div>}
      {settings.error && <ErrorBox message={settings.error} />}
      <Card title="Detection configuration" className="mb-6">
        <p className="mb-4 text-xs text-slate-400">Authorized monitoring root: <span className="font-mono text-slate-200">{settings.data?.authorized_root}</span> (set in backend/.env)</p>
        <form onSubmit={save}>
          <div className="grid gap-4 md:grid-cols-2">
            {settings.data?.settings.map((s) => (
              <label key={s.key} className="text-xs text-slate-400">{s.description}
                <div className="mt-1 flex items-center gap-2">
                  <span className="w-48 shrink-0 font-mono text-[11px] text-slate-500">{s.key}</span>
                  <Input className="w-full" value={draft[s.key] ?? ''} disabled={!isAdmin} onChange={(e) => setDraft({ ...draft, [s.key]: e.target.value })} />
                </div></label>))}
          </div>
          {isAdmin ? <Button type="submit" className="mt-5">Save settings</Button> : <p className="mt-4 text-xs text-slate-500">Only administrators can change settings.</p>}
        </form>
      </Card>
      {isAdmin && (
        <Card title="Users">
          <TableWrap><table className="mb-5"><thead><tr><Th>Username</Th><Th>Email</Th><Th>Role</Th></tr></thead><tbody>
            {users.data?.map((u) => <tr key={u.id}><Td>{u.username}</Td><Td>{u.email}</Td><Td>{u.role}</Td></tr>)}</tbody></table></TableWrap>
          <form onSubmit={addUser} className="flex flex-wrap items-end gap-3">
            <Input placeholder="username" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} required />
            <Input placeholder="email" type="email" value={nu.email} onChange={(e) => setNu({ ...nu, email: e.target.value })} required />
            <Input placeholder="password (10+ chars)" type="password" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} required />
            <select value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })} className="rounded-lg border border-line bg-navy px-3 py-2 text-sm">
              <option value="admin">admin</option><option value="analyst">analyst</option><option value="viewer">viewer</option></select>
            <Button type="submit">Add user</Button>
          </form>
        </Card>)}
    </>
  )
}
