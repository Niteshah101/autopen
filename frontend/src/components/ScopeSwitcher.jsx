import { Crosshair } from 'lucide-react'
import { useState } from 'react'
import { get, post } from '../lib/api.js'
import { useChat } from '../lib/chat.jsx'

/** Picks the scope that new commands and chats are checked against and saved in. */
export default function ScopeSwitcher({ scope, onSwitched }) {
  const { busy } = useChat()
  const [scopes, setScopes] = useState([])
  const [error, setError] = useState('')
  const options = scopes.some((s) => s.id === scope?.id) ? scopes : [scope, ...scopes].filter(Boolean)

  const load = () => get('/scopes').then(setScopes, () => {})
  const change = async (event) => {
    setError('')
    try {
      await post(`/scopes/${event.target.value}/activate`)
      await onSwitched()
    } catch (e) {
      setError(e.message)
    }
  }

  return (
    <label className="switcher" title={busy ? 'Wait for the assistant to finish before switching' : undefined}>
      <Crosshair /> <span>Scope</span>
      <select value={scope?.id ?? ''} disabled={busy || !scope} onPointerEnter={load} onFocus={load} onChange={change}>
        {options.map((s) => <option key={s.id} value={s.id}>{s.id === scope?.id ? scope.name : s.name}</option>)}
      </select>
      {error && <span className="red" role="alert">{error}</span>}
    </label>
  )
}
