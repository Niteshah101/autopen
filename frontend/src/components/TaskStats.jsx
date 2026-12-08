import { CircleCheck, CircleX, LoaderCircle } from 'lucide-react'
import { Link } from 'react-router-dom'
import { usePoll } from '../lib/usePoll.js'
import { Notice, Panel } from './ui.jsx'
import { Donut } from './viz.jsx'

const KINDS = [
  ['successful', 'Successful', CircleCheck, 'teal'],
  ['unsuccessful', 'Unsuccessful', CircleX, 'red'],
  ['running', 'Running', LoaderCircle, 'dim'],
]

/** Results of every command, in total and for each scope folder. */
export default function TaskStats() {
  const scopes = usePoll('/scopes', 3000)
  const list = scopes.data ?? []
  const total = list.reduce((sum, s) => sum + s.commands, 0)
  const count = (kind) => list.reduce((sum, s) => sum + s.results[kind], 0)

  return (
    <Panel title="Task results" className="wide" aside={<span className="meta">All scopes</span>}>
      {scopes.error && <Notice>{scopes.error}</Notice>}
      {scopes.data && (
        <div className="stats">
          <div className="stats-head">
            <Donut
              label="tasks"
              segments={[
                { value: count('successful'), className: 'successful' },
                { value: count('unsuccessful'), className: 'unsuccessful' },
                { value: count('running'), className: 'running' },
              ]}
            />
            <dl className="totals">
              <div><dt>Total tasks</dt><dd>{total}</dd></div>
              {KINDS.map(([kind, label, Icon, tone]) => (
                <div key={kind}><dt><Icon className={tone} /> {label}</dt><dd>{count(kind)}</dd></div>
              ))}
            </dl>
          </div>
          <div className="table">
            <table>
              <thead>
                <tr>
                  <th scope="col">Scope</th>
                  <th scope="col" className="share">Share of results</th>
                  <th scope="col">Successful</th>
                  <th scope="col">Unsuccessful</th>
                  <th scope="col">Total</th>
                </tr>
              </thead>
              <tbody>
                {list.map((s) => (
                  <tr key={s.id}>
                    <th scope="row"><Link to={`/settings/${s.id}`}>{s.name}</Link></th>
                    <td className="share"><ResultBar scope={s} /></td>
                    <td>{s.results.successful}</td>
                    <td>{s.results.unsuccessful}</td>
                    <td>{s.commands}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="hint">Successful means the tool finished without an error. Unsuccessful includes failed, timed out, stopped and interrupted tasks.</p>
        </div>
      )}
    </Panel>
  )
}

function ResultBar({ scope }) {
  if (scope.commands === 0) return <span className="meta">No tasks yet</span>
  const parts = KINDS.filter(([kind]) => scope.results[kind] > 0)
  return (
    <span className="result-bar" aria-hidden="true">
      {parts.map(([kind, label]) => (
        <i key={kind} className={kind} style={{ flexGrow: scope.results[kind] }} title={`${label}: ${scope.results[kind]} of ${scope.commands}`} />
      ))}
    </span>
  )
}
