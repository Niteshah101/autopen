import { Bug, Coins, FolderCheck, MessageSquare, Radar, SquareTerminal, Terminal, Zap } from 'lucide-react'
import { Link } from 'react-router-dom'
import KeyList from '../components/KeyList.jsx'
import MoreList from '../components/MoreList.jsx'
import ProcessList from '../components/ProcessList.jsx'
import TaskStats from '../components/TaskStats.jsx'
import ToolInventory from '../components/ToolInventory.jsx'
import { Skeleton, StatTile } from '../components/viz.jsx'
import { Notice, Panel, RunStatus } from '../components/ui.jsx'
import { date, duration } from '../lib/format.js'
import { usePoll } from '../lib/usePoll.js'

export default function Overview({ status, scope }) {
  const scopes = usePoll('/scopes', 3000)
  const server = status.data?.hexstrike
  const online = Boolean(server?.online)

  const list = scopes.data ?? []
  const totals = list.reduce(
    (a, s) => ({
      commands: a.commands + s.commands,
      ok: a.ok + s.results.successful,
      bad: a.bad + s.results.unsuccessful,
      running: a.running + s.results.running,
    }),
    { commands: 0, ok: 0, bad: 0, running: 0 },
  )
  const tokens = status.data?.tokens
  const tokenTotal = tokens && tokens.input + tokens.output + tokens.cache_read + tokens.cache_write

  return (
    <div className="page">
      <section className={`hero ${online ? 'online' : server || status.error ? 'offline' : ''}`}>
        <div className="hero-main">
          <span className={`hero-dot ${online ? 'on' : server || status.error ? 'off' : ''}`} />
          <div>
            <h1>{online ? 'HexStrike is online' : server ? 'HexStrike is offline' : status.error ? 'Backend is offline' : 'Connecting…'}</h1>
            <p>
              {online && <><code>{server.url}</code> · up for {duration(server.uptime)}</>}
              {!online && (server?.error ?? status.error ?? 'Waiting for the backend…')}
            </p>
            <div className="hero-actions">
              <Link className="button primary" to="/scan/new"><Radar /> New scan</Link>
              <Link className="button" to="/webtest"><Bug /> Web test</Link>
              <Link className="button" to="/assistant"><MessageSquare /> Ask Claude</Link>
              <Link className="button" to="/console"><SquareTerminal /> Console</Link>
            </div>
          </div>
        </div>
        <dl className="hero-facts">
          <div><dt>Active scope</dt><dd>{scope?.name ?? '–'}</dd></div>
          <div><dt>Targets in scope</dt><dd>{scope ? scope.rules.length : '–'}</dd></div>
          <div><dt>Model</dt><dd className="mono-sm">{status.data?.model ?? '–'}</dd></div>
          <div><dt>Auto-approve</dt><dd className={status.data?.auto_approve ? 'teal' : 'dim'}>{status.data?.auto_approve ? 'On' : 'Off'}</dd></div>
        </dl>
      </section>

      <div className="kpis">
        <StatTile label="Scopes" value={scopes.data ? list.length : '–'} icon={FolderCheck} tone="teal" />
        <StatTile label="Commands run" value={scopes.data ? totals.commands : '–'} icon={Terminal} tone="teal" hint={`${totals.ok} ok · ${totals.bad} failed`} />
        <StatTile label="Running now" value={server ? (server.processes?.length ?? 0) : '–'} icon={Zap} tone={server?.processes?.length ? 'amber' : 'teal'} />
        <StatTile label="Tokens used" value={tokens ? compact(tokenTotal) : '–'} icon={Coins} tone="violet" hint={tokens?.key} />
      </div>

      <div className="grid">
        <TaskStats />
        <Panel title="Running now"><ProcessList status={status} /></Panel>
        <Panel title="API keys" aside={status.data && <span className="meta">{status.data.model}</span>}>
          <KeyList />
        </Panel>

        <RecentActivity scope={scope} />

        <Panel
          title={scope ? `Scope: ${scope.name}` : 'Scope'}
          aside={scope && <Link to={`/settings/${scope.id}`}>Edit scope</Link>}
        >
          <p className="hint">Commands aimed anywhere else are refused.</p>
          <ul className="chips installed">
            {scope?.rules.map((rule) => <li key={rule}>{rule}</li>)}
          </ul>
        </Panel>

        <ToolInventory online={online} />
      </div>
    </div>
  )
}

function compact(n) {
  if (n == null) return '–'
  if (n < 1000) return `${n}`
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`
  return `${(n / 1_000_000).toFixed(1)}M`
}

const ACTIVITY = {
  command: [Terminal, (r) => r.command, (r) => `/console?run=${r.id}`],
  scan: [Radar, (s) => `Network scan of ${s.target}`, (s) => `/scan/${s.id}`],
  webtest: [Bug, (t) => `Web test of ${t.target || t.title}`, (t) => `/webtest/${t.id}`],
}

function RecentActivity({ scope }) {
  const runs = usePoll(scope && `/scopes/${scope.id}/runs`, 3000)
  const scans = usePoll(scope && `/scopes/${scope.id}/scans`, 5000)
  const webtests = usePoll(scope && `/scopes/${scope.id}/webtests`, 5000)
  const loading = !runs.data && !scans.data && !webtests.data

  const items = [
    ...(runs.data ?? []).map((r) => ({ key: `r${r.id}`, type: 'command', at: r.started_at, status: r.status, data: r })),
    ...(scans.data ?? []).map((s) => ({ key: `s${s.id}`, type: 'scan', at: s.started_at, status: s.status, data: s })),
    ...(webtests.data ?? []).map((t) => ({ key: `w${t.id}`, type: 'webtest', at: t.created_at, status: t.report ? 'done' : (t.progress?.active ? 'running' : undefined), data: t })),
  ].sort((a, b) => b.at - a.at)

  return (
    <Panel title="Recent activity" className="wide" aside={<Link to="/console">Open console</Link>}>
      {(runs.error || scans.error || webtests.error) && <Notice>{runs.error || scans.error || webtests.error}</Notice>}
      {loading && <Skeleton lines={4} />}
      {!loading && items.length === 0 && (
        <div className="empty-cta">
          <p>Nothing has happened in this scope yet.</p>
          <div className="hero-actions">
            <Link className="button primary" to="/scan/new"><Radar /> Start a scan</Link>
            <Link className="button" to="/assistant"><MessageSquare /> Ask Claude</Link>
          </div>
        </div>
      )}
      {!loading && items.length > 0 && (
        <MoreList items={items} limit={7} noun="item" reset={scope?.id}
          render={(it) => {
            const [Icon, label, href] = ACTIVITY[it.type]
            return (
              <li key={it.key}>
                <Link className="activity" to={href(it.data)}>
                  <span className={`activity-kind ${it.type}`}><Icon /></span>
                  <code>{label(it.data)}</code>
                  <span className="activity-meta">
                    {it.status && <RunStatus status={it.status} />}
                    <span className="meta">{date(it.at)}</span>
                  </span>
                </Link>
              </li>
            )
          }} />
      )}
    </Panel>
  )
}
