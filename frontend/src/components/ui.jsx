import { Ban, CircleCheck, CircleX, Clock, LoaderCircle, Unplug } from 'lucide-react'
import { useEffect, useState } from 'react'
import { get } from '../lib/api.js'
import { date, duration } from '../lib/format.js'

export function Panel({ title, aside, className = '', children }) {
  return (
    <section className={`panel ${className}`}>
      <header>
        <h2>{title}</h2>
        {aside}
      </header>
      {children}
    </section>
  )
}

export function Notice({ children }) {
  return <p className="notice" role="alert"><CircleX /> <span>{children}</span></p>
}

const STATUS = {
  running: [LoaderCircle, 'teal spin', 'Running'],
  done: [CircleCheck, 'teal', 'Done'],
  failed: [CircleX, 'red', 'Failed'],
  stopped: [Ban, 'dim', 'Stopped'],
  interrupted: [Unplug, 'amber', 'Interrupted'],
  'timed out': [Clock, 'amber', 'Timed out'],
}

export function RunStatus({ status }) {
  const [Icon, tone, label] = STATUS[status]
  return <span className={`run-status ${tone}`}><Icon /> {label}</span>
}

export function RunMeta({ run }) {
  return (
    <span className="meta">
      {date(run.started_at)}
      {run.duration != null && ` · ${duration(run.duration)}`}
      {run.return_code != null && ` · exit ${run.return_code}`}
    </span>
  )
}

export function Output({ run }) {
  if (run.status === 'running') return <pre className="output dim">Output appears when the command finishes.</pre>
  const empty = run.status === 'interrupted' ? 'AutoPen stopped before the output was collected.' : 'The command printed nothing.'
  return <pre className="output" tabIndex={0}>{run.output || empty}</pre>
}

/** Lists leave output out, so fetch it for the one run being read. */
export function SavedOutput({ run }) {
  const [full, setFull] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    let current = true
    setFull(null)
    setError('')
    get(`/runs/${run.id}`).then((r) => current && setFull(r), (e) => current && setError(e.message))
    return () => { current = false }
  }, [run.id, run.status])
  if (error) return <Notice>{error}</Notice>
  return full ? <Output run={full} /> : <pre className="output dim">Loading…</pre>
}
