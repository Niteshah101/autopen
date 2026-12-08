import { Ban, Circle, CircleCheck, CircleMinus, CircleX, Download, ExternalLink, LoaderCircle, Plus, Radar, Square, Unplug } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import MoreList from '../components/MoreList.jsx'
import { Notice, Panel } from '../components/ui.jsx'
import { post } from '../lib/api.js'
import { date, duration, roughly } from '../lib/format.js'
import { usePoll } from '../lib/usePoll.js'

const STATE = {
  waiting: [Circle, 'dim', 'Waiting'],
  running: [LoaderCircle, 'teal spin', 'Running'],
  done: [CircleCheck, 'teal', 'Done'],
  skipped: [CircleMinus, 'dim', 'Skipped'],
  failed: [CircleX, 'red', 'Failed'],
  stopped: [Ban, 'dim', 'Stopped'],
  interrupted: [Unplug, 'amber', 'Interrupted'],
}

/** A guided scan of one target. The backend does the work, so it continues when you leave the page. */
export default function Scan({ scope }) {
  const { scanId } = useParams()
  const navigate = useNavigate()
  const list = usePoll(scope && `/scopes/${scope.id}/scans`, 3000)
  const scans = list.data ?? []
  const creating = scanId === 'new'
  // Without a choice, show the scan that is running now.
  const shown = creating ? null : scans.find((s) => s.id === scanId) ?? (scanId ? null : scans.find((s) => s.status === 'running'))
  const scan = usePoll(shown && `/scans/${shown.id}`, shown?.status === 'running' ? 1000 : 10000)

  const started = async (created) => {
    await list.refresh()
    navigate(`/scan/${created.id}`)
  }

  return (
    <div className="page">
      <h1>Network scan</h1>
      {(list.error || scan.error) && <Notice>{list.error || scan.error}</Notice>}
      <div className="scan">
        <Steps scan={shown ? scan.data : null} />
        <div>
          {shown ? (
            scan.data && <Result key={shown.id} scan={scan.data} onChanged={() => Promise.all([scan.refresh(), list.refresh()])} />
          ) : (
            scope && <NewScan key={scope.id} scope={scope} onStarted={started} />
          )}
          <Panel title="Saved scans" aside={scope && <code className="meta">{scope.path}/scans</code>}>
            {list.data?.length === 0 && <p className="empty">No scans in this scope yet.</p>}
            <MoreList items={scans} limit={6} noun="scan" reset={scope?.id}
              render={(s) => (
                <li key={s.id}>
                  <Link className="recent" to={`/scan/${s.id}`} aria-current={s.id === shown?.id ? 'page' : undefined}>
                    <code>{s.target}</code>
                    <span><State status={s.status} /> <span className="meta">{date(s.started_at)}</span></span>
                    {s.status === 'done' && <Severities counts={s.severities} />}
                  </Link>
                </li>
              )} />
          </Panel>
        </div>
      </div>
    </div>
  )
}

function State({ status }) {
  const [Icon, tone, label] = STATE[status]
  return <span className={`run-status ${tone}`}><Icon /> {label}</span>
}

function Severities({ counts }) {
  const found = Object.entries(counts).filter(([, n]) => n > 0)
  return (
    <span className="severities">
      {found.length ? found.map(([level, n]) => <span key={level} className={level}>{n} {level}</span>) : 'No open ports found'}
    </span>
  )
}

const PLAN = [
  ['Check the connection', 'Is the target switched on and answering?'],
  ['Find open ports', 'Ports are like doors into a machine. This finds the ones that are open.'],
  ['Identify services', 'Finds which program is behind each door, its version, and its published weaknesses (CVEs).'],
  ['Test for weaknesses', "Runs nmap's safe checks for well-known problems. Nothing is attacked."],
  ['Explain the findings', 'Claude puts the results in plain words and suggests fixes.'],
  ['Create the report', 'Saves everything as a web page in the scope folder.'],
].map(([title, about]) => ({ id: title, title, about, status: 'waiting', detail: '', commands: [] }))

function Steps({ scan }) {
  const steps = scan?.steps ?? PLAN
  const position = steps.findIndex((s) => s.status === 'running') + 1
  return (
    <Panel title={scan ? 'Progress' : 'What will happen'} aside={position > 0 && <span className="meta">Step {position} of {steps.length}</span>}>
      {scan?.remaining != null && (
        <div className="time-left">
          <span className="meta">Time left</span>
          <strong>{roughly(scan.remaining)}</strong>
          <span className="meta">{duration(Math.round(scan.elapsed))} so far. This changes as the scan learns more.</span>
        </div>
      )}
      <ol className="rows steps" style={{ listStyle: 'none', padding: 0 }}>
        {steps.map((step) => {
          const [Icon, tone, label] = STATE[step.status]
          return (
            <li key={step.id} className={step.status} aria-current={step.status === 'running' ? 'step' : undefined}>
              <Icon className={tone} aria-label={label} />
              <div>
                <header>
                  <strong>{step.title}</strong>
                  {step.duration != null && <span className="meta">{duration(step.duration)}</span>}
                </header>
                <p className="dim">{step.about}</p>
                {step.detail && <p>{step.detail}</p>}
                {step.commands.length > 0 && (
                  <details>
                    <summary>Technical details</summary>
                    {step.commands.map((c, i) => <code key={i} className="line">{c}</code>)}
                  </details>
                )}
              </div>
            </li>
          )
        })}
      </ol>
    </Panel>
  )
}

function NewScan({ scope, onStarted }) {
  const targets = scope.rules.filter((rule) => !rule.startsWith('*') && !rule.includes(':'))
  const [target, setTarget] = useState(targets.length === 1 ? targets[0] : '')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (event) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await onStarted(await post(`/scopes/${scope.id}/scans`, { target }))
    } catch (e) {
      setError(e.message)
      setBusy(false)
    }
  }

  return (
    <Panel title="Start a scan">
      <form onSubmit={submit}>
        <p className="hint">Enter one target. AutoPen finds its open services and possible weaknesses, then writes a report with fixes.</p>
        <div>
          <input
            aria-label="Target" placeholder="IP address, network or hostname" spellCheck={false} autoComplete="off" autoFocus
            value={target} onChange={(e) => { setTarget(e.target.value); setError('') }}
          />
          <button className="primary" disabled={busy || !target.trim()}><Radar /> Start scan</button>
        </div>
        {targets.length > 0 && (
          <div className="suggestions" role="group" aria-label={`Targets in ${scope.name}`}>
            {targets.map((t) => <button key={t} type="button" onClick={() => { setTarget(t); setError('') }}>{t}</button>)}
          </div>
        )}
        {error && <Notice>{error}</Notice>}
        <p className="hint">
          Scan only machines you are allowed to test. Starting runs all steps without asking again. Program names and versions
          are looked up at vulners.com, and the findings are sent to Claude.
        </p>
      </form>
    </Panel>
  )
}

function Result({ scan, onChanged }) {
  const [stopping, setStopping] = useState(false)
  const [error, setError] = useState('')
  const ports = scan.hosts.flatMap((h) => h.ports.map((p) => ({ ...p, host: h.name })))

  const stop = async () => {
    setStopping(true)
    setError('')
    try {
      await post(`/scans/${scan.id}/stop`)
      await onChanged()
    } catch (e) {
      setError(e.message)
    }
    setStopping(false)
  }

  const report = `/api/scans/${scan.id}/report`
  return (
    <Panel
      title={scan.has_report ? `Report for ${scan.target}` : scan.target}
      aside={(
        <div className="actions">
          {scan.status === 'running' ? (
            <button className="danger" disabled={stopping} onClick={stop}><Square /> {stopping ? 'Stopping…' : 'Stop scan'}</button>
          ) : (
            <Link className="button" to="/scan/new"><Plus /> New scan</Link>
          )}
          {scan.has_report && (
            <>
              <a className="button" href={report} target="_blank" rel="noreferrer"><ExternalLink /> Open</a>
              <a className="button" href={`${report}?download=true`}><Download /> Download</a>
            </>
          )}
        </div>
      )}
    >
      {error && <Notice>{error}</Notice>}
      {scan.error && <Notice>{scan.error}</Notice>}
      {scan.has_report ? (
        <iframe className="report-frame" title={`Report for ${scan.target}`} src={report} sandbox="allow-popups allow-popups-to-escape-sandbox" />
      ) : (
        <>
          {scan.status === 'running' && <p className="hint">Results appear here as they are found. You can visit other pages while this runs.</p>}
          {scan.status === 'stopped' && <p className="hint">You stopped this scan, so it has no report.</p>}
          {scan.status === 'interrupted' && <p className="hint">AutoPen was closed during this scan, so it has no report.</p>}
          {ports.length > 0 && (
            <div className="table ports">
              <table>
                <thead><tr><th scope="col">Machine</th><th scope="col">Port</th><th scope="col">Service</th><th scope="col">Program</th><th scope="col">Possible CVEs</th></tr></thead>
                <tbody>
                  {ports.map((p) => (
                    <tr key={`${p.host}:${p.port}`}>
                      <td>{p.host}</td><td>{p.port}</td><td>{p.service || 'unknown'}</td>
                      <td>{[p.product, p.version].filter(Boolean).join(' ') || '–'}</td><td>{p.cves.length || '–'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Panel>
  )
}
