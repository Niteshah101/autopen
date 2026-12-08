import { useState } from 'react'
import { post, put } from '../lib/api.js'
import { Notice } from './ui.jsx'

/** Creates a scope, or edits the given one. */
export default function ScopeForm({ scope, onSaved, onCancel }) {
  const [name, setName] = useState(scope?.name ?? '')
  const [targets, setTargets] = useState(scope?.rules.join('\n') ?? '')
  const [authorized, setAuthorized] = useState(false)
  const [error, setError] = useState('')
  const [state, setState] = useState('idle') // idle | saving | saved

  const rules = targets.split(/[\n,]+/).map((r) => r.trim()).filter(Boolean)
  const added = rules.some((r) => !scope?.rules.includes(r))
  const changed = !scope || name.trim() !== scope.name || rules.join() !== scope.rules.join()

  const edit = (set) => (event) => {
    set(event.target.value)
    setState('idle')
    setError('')
  }

  const save = async (event) => {
    event.preventDefault()
    setState('saving')
    setError('')
    try {
      const saved = await (scope ? put(`/scopes/${scope.id}`, { name, rules }) : post('/scopes', { name, rules }))
      setName(saved.name)
      setTargets(saved.rules.join('\n'))
      setAuthorized(false)
      setState('saved')
      onSaved(saved)
    } catch (e) {
      setError(e.message)
      setState('idle')
    }
  }

  return (
    <form className="scope-form" onSubmit={save}>
      <label>
        <span>Name</span>
        <input required maxLength={60} autoFocus={!scope} placeholder="Metasploitable VM" value={name} onChange={edit(setName)} />
        <small>The history folder gets this name.</small>
      </label>
      <label>
        <span>Targets</span>
        <textarea
          required rows={Math.min(12, Math.max(4, rules.length + 1))} spellCheck={false}
          placeholder={'192.168.56.10\n10.10.5.0/24\n*.web-security-academy.net'}
          value={targets} onChange={edit(setTargets)}
        />
        <small>One per line: an IP, a range such as 10.10.5.0/24, a hostname, or *.domain for all subdomains.</small>
      </label>
      {added && (
        <label className="check">
          <input type="checkbox" required checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          <span>I have permission to test these targets</span>
        </label>
      )}
      {error && <Notice>{error}</Notice>}
      <div className="actions">
        <button className="primary" disabled={state === 'saving' || !changed}>{scope ? 'Save changes' : 'Create scope'}</button>
        {onCancel && <button type="button" onClick={onCancel}>Cancel</button>}
        {state === 'saved' && !changed && <span className="teal" role="status">Saved</span>}
      </div>
    </form>
  )
}
