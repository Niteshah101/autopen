import { Check, Pencil, ShieldAlert, ShieldCheck, X, Zap } from 'lucide-react'
import { useEffect, useState } from 'react'
import { post } from '../lib/api.js'
import { Output, RunMeta, RunStatus } from './ui.jsx'

/** A command Claude proposed: a decision while pending, a record afterwards. */
export default function CommandCard({ item, scopeId, busy, onDecide }) {
  if (item.state === 'pending') return <Pending item={item} scopeId={scopeId} busy={busy} onDecide={onDecide} />
  if (item.state === 'rejected') {
    return (
      <article className="command rejected">
        <header><X /> You rejected this command</header>
        <code className="line">{item.command}</code>
        {item.note && <p>{item.note}</p>}
      </article>
    )
  }
  const { run } = item
  return (
    <article className="command">
      <header>
        <RunStatus status={run.status} />
        {item.auto && <span className="run-status amber"><Zap /> Auto-approved</span>}
        {item.edited && <span className="meta">Edited by you</span>}
        <RunMeta run={run} />
        {item.sent_chars < run.output.length && (
          <span className="meta" title="Claude gets a condensed version and can search the rest">
            Claude read {item.sent_chars.toLocaleString()} of {run.output.length.toLocaleString()} characters
          </span>
        )}
      </header>
      <code className="line">{run.command}</code>
      <details open={run.status === 'failed'}>
        <summary>Output</summary>
        <Output run={run} />
      </details>
    </article>
  )
}

function Pending({ item, scopeId, busy, onDecide }) {
  const [mode, setMode] = useState('review') // review | edit | reject
  const [command, setCommand] = useState(item.command)
  const [note, setNote] = useState('')
  const [verdict, setVerdict] = useState(item.verdict)

  // Check edits as you type. The backend checks again before running anything.
  useEffect(() => {
    if (command === item.command) {
      setVerdict(item.verdict)
      return
    }
    setVerdict(null)
    let current = true
    const timer = setTimeout(() => {
      post(`/scopes/${scopeId}/check`, { command }).then(
        (v) => current && setVerdict(v),
        (e) => current && setVerdict({ ok: false, reason: e.message }),
      )
    }, 250)
    return () => {
      current = false
      clearTimeout(timer)
    }
  }, [command, item, scopeId])

  const decide = (approve) => onDecide({ tool_use_id: item.tool_use_id, approve, command, note })

  return (
    <article className="command pending">
      <header>Claude wants to run a command</header>
      <p>{item.reason}</p>
      {mode === 'edit' ? (
        <textarea
          className="line" aria-label="Command" autoFocus rows={2} spellCheck={false}
          value={command} onChange={(e) => setCommand(e.target.value)}
        />
      ) : (
        <code className="line">{command}</code>
      )}
      <p className={`verdict ${verdict ? (verdict.ok ? 'teal' : 'red') : 'dim'}`} role="status">
        {verdict?.ok === false ? <ShieldAlert /> : <ShieldCheck />}
        {verdict ? `${verdict.ok ? '' : 'Blocked: '}${verdict.reason}` : 'Checking scope…'}
      </p>
      {mode === 'reject' ? (
        <form className="actions" onSubmit={(e) => { e.preventDefault(); decide(false) }}>
          <input
            autoFocus aria-label="Reason" placeholder="Tell Claude why (optional)"
            value={note} onChange={(e) => setNote(e.target.value)}
          />
          <button className="danger" disabled={busy}>Reject command</button>
          <button type="button" onClick={() => setMode('review')}>Back</button>
        </form>
      ) : (
        <div className="actions">
          <button className="primary" disabled={busy || !verdict?.ok} onClick={() => decide(true)}>
            <Check /> Approve and run
          </button>
          {mode === 'edit' ? (
            <button onClick={() => { setCommand(item.command); setMode('review') }}>Undo edits</button>
          ) : (
            <button disabled={busy} onClick={() => setMode('edit')}><Pencil /> Edit</button>
          )}
          <button disabled={busy} onClick={() => setMode('reject')}><X /> Reject</button>
        </div>
      )}
    </article>
  )
}
