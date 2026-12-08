import { Zap } from 'lucide-react'
import { useState } from 'react'
import { put } from '../lib/api.js'

/** Lets Claude's in-scope commands run without a click. The backend holds the switch. */
export default function AutoApprove({ enabled, onChanged }) {
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const toggle = async () => {
    setSaving(true)
    setError('')
    try {
      await put('/auto-approve', { enabled: !enabled })
      await onChanged()
    } catch (e) {
      setError(e.message)
    } finally {
      setSaving(false)
    }
  }

  const hint = enabled
    ? 'In-scope commands from Claude run without asking. Click to turn off; a running command still finishes.'
    : 'Click to run in-scope commands from Claude without asking'
  return (
    <button
      className={`auto-approve ${error ? 'red' : ''}`} aria-label="Auto-approve" aria-pressed={enabled ?? false}
      title={error || hint} disabled={saving || enabled == null} onClick={toggle}
    >
      <Zap /> <span>Auto-approve</span> <b>{error ? 'Error' : enabled ? 'On' : 'Off'}</b>
    </button>
  )
}
