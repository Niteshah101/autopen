import { KeyRound, Plus } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { get, post } from '../lib/api.js'
import { useToast } from '../lib/toast.jsx'
import { Notice } from './ui.jsx'

export default function KeyList({ showAdd = false }) {
  const [keys, setKeys] = useState(null)
  const [checks, setChecks] = useState({}) // key id -> 'busy' | {ok, message}
  const [error, setError] = useState('')

  const load = useCallback(() => {
    get('/keys').then(setKeys, (e) => setError(e.message))
  }, [])

  useEffect(() => { load() }, [load])

  const verify = async (id) => {
    setChecks((c) => ({ ...c, [id]: 'busy' }))
    const result = await post(`/keys/${id}/verify`).catch((e) => ({ ok: false, message: e.message }))
    setChecks((c) => ({ ...c, [id]: result }))
  }

  const activate = (id) => post(`/keys/${id}/activate`).then(setKeys, (e) => setError(e.message))

  return (
    <>
      {error && <Notice>{error}</Notice>}
      {keys?.length === 0 && !showAdd && (
        <p className="empty">No keys found. Add one per line to <code>.secret_key.md</code>, then reload.</p>
      )}
      {keys?.length === 0 && showAdd && (
        <p className="empty">No keys yet. Paste an Anthropic key (<code>sk-ant-…</code>) below to start.</p>
      )}
      <ul className="rows">
        {keys?.map((key) => {
          const check = checks[key.id]
          return (
            <li key={key.id} className="key">
              <KeyRound className={key.active ? 'teal' : 'dim'} />
              <div>
                <strong>{key.name}</strong>
                <code>{key.masked}</code>
                {check && check !== 'busy' && (
                  <span className={check.ok ? 'teal' : 'red'} role="status">{check.message}</span>
                )}
                {!key.usable && <span className="meta">Not used by AutoPen</span>}
              </div>
              {key.active && <em className="badge teal">In use</em>}
              {key.usable && !key.active && <button onClick={() => activate(key.id)}>Use</button>}
              {key.usable && (
                <button disabled={check === 'busy'} onClick={() => verify(key.id)}>
                  {check === 'busy' ? 'Testing…' : 'Test key'}
                </button>
              )}
            </li>
          )
        })}
      </ul>
      {showAdd && <AddKey onAdded={setKeys} />}
    </>
  )
}

function AddKey({ onAdded }) {
  const toast = useToast()
  const [name, setName] = useState('')
  const [key, setKey] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const submit = async (event) => {
    event.preventDefault()
    if (!key.trim()) return
    setBusy(true)
    setError('')
    try {
      onAdded(await post('/keys', { name: name.trim(), key: key.trim() }))
      setName('')
      setKey('')
      toast('API key added and set as active', 'success')
    } catch (e) {
      setError(e.message)
      toast(e.message, 'error')
    }
    setBusy(false)
  }

  return (
    <form className="add-key" onSubmit={submit}>
      <p className="hint">Add a new API key. It is saved to <code>.secret_key.md</code> on this machine and never shown in full again.</p>
      <div className="field">
        <span>Name <span className="dim">(optional)</span></span>
        <input value={name} spellCheck={false} autoComplete="off" placeholder="e.g. My Anthropic key"
               onChange={(e) => setName(e.target.value)} />
      </div>
      <div className="field">
        <span>API key</span>
        <input value={key} spellCheck={false} autoComplete="off" placeholder="sk-ant-…"
               onChange={(e) => { setKey(e.target.value); setError('') }} />
      </div>
      {error && <Notice>{error}</Notice>}
      <div className="actions">
        <button className="primary" disabled={busy || !key.trim()}><Plus /> {busy ? 'Saving…' : 'Add key'}</button>
      </div>
    </form>
  )
}
