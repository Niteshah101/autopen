import { Square } from 'lucide-react'
import { useState } from 'react'
import { post } from '../lib/api.js'
import { Notice } from './ui.jsx'

/** Everything HexStrike is running right now, including jobs other clients started. */
export default function ProcessList({ status }) {
  const [stopping, setStopping] = useState(null)
  const [error, setError] = useState('')
  const server = status.data?.hexstrike
  const processes = server?.processes ?? []

  const stop = async (pid) => {
    setStopping(pid)
    setError('')
    try {
      await post(`/processes/${pid}/terminate`)
    } catch (e) {
      setError(e.message)
    }
    await status.refresh()
    setStopping(null)
  }

  return (
    <>
      {error && <Notice>{error}</Notice>}
      {processes.length === 0 && (
        <p className="empty">{server?.online ? 'Nothing is running on HexStrike.' : 'Available when HexStrike is online.'}</p>
      )}
      <ul className="rows">
        {processes.map((p) => (
          <li key={p.pid} className="process live">
            <div>
              <code><span className="live-dot" aria-hidden="true" />{p.command}</code>
              <span className="meta">PID {p.pid} · {p.status} · {p.runtime}</span>
            </div>
            <button className="danger" disabled={stopping === p.pid} onClick={() => stop(p.pid)}>
              <Square /> {stopping === p.pid ? 'Stopping…' : 'Stop'}
            </button>
          </li>
        ))}
      </ul>
    </>
  )
}
