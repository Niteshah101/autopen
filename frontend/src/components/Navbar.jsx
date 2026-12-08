import { Activity, Bug, Files, Moon, MessageSquare, Radar, Search, Settings, SquareTerminal, Sun } from 'lucide-react'
import { Link, NavLink } from 'react-router-dom'
import { useChat } from '../lib/chat.jsx'
import { usePrefs } from '../lib/prefs.jsx'
import AutoApprove from './AutoApprove.jsx'
import ScopeSwitcher from './ScopeSwitcher.jsx'

/** The one bar shown on every page: navigation, live system load, tokens and scope. */
export default function Navbar({ status, scope, onOpenPalette }) {
  const { chat } = useChat()
  const prefs = usePrefs()
  const server = status.data?.hexstrike
  const running = server?.processes.length ?? 0
  return (
    <header className="navbar">
      <Link to="/" className="brand" aria-label="AutoPen, go to the home page">
        <span className="brand-mark" aria-hidden="true">&gt;<i>_</i></span>
        <span>AutoPen</span>
      </Link>
      <nav aria-label="Main">
        <NavLink to="/" end aria-label="Overview"><Activity /> <span>Overview</span></NavLink>
        <NavLink to="/assistant" aria-label={chat?.pending ? 'Assistant, command to review' : 'Assistant'}>
          <MessageSquare /> <span>Assistant</span>
          {chat?.pending && <em className="badge amber">Review</em>}
        </NavLink>
        <NavLink to="/scan" aria-label={status.data?.scanning ? 'Network scan, running' : 'Network scan'}>
          <Radar /> <span>Network scan</span>
          {status.data?.scanning && <em className="badge teal">Running</em>}
        </NavLink>
        <NavLink to="/webtest" aria-label={status.data?.webtesting ? 'Web test, running' : 'Web test'}>
          <Bug /> <span>Web test</span>
          {status.data?.webtesting && <em className="badge teal">Running</em>}
        </NavLink>
        <NavLink to="/console" aria-label={running ? `Console, ${running} running` : 'Console'}>
          <SquareTerminal /> <span>Console</span>
          {running > 0 && <em className="badge teal">{running}</em>}
        </NavLink>
        <NavLink to="/reports" aria-label="Reports"><Files /> <span>Reports</span></NavLink>
      </nav>
      <div className="vitals" role="group" aria-label="Live system status">
        <ServerState server={server} error={status.error} />
        <NavMeter label="CPU" value={server?.cpu} tone="teal" />
        <NavMeter label="Mem" name="Memory" value={server?.memory} tone="violet" />
        <NavMeter label="Disk" value={server?.disk} tone="amber" />
        <Tokens used={status.data?.tokens} />
      </div>
      <div className="nav-end">
        <button className="cmd-button" onClick={onOpenPalette} title="Command palette (Ctrl/⌘ K)" aria-label="Open command palette">
          <Search /> <span>Search</span> <kbd>⌘K</kbd>
        </button>
        <button className="icon theme-toggle" onClick={prefs?.toggleTheme} aria-label="Toggle light or dark theme"
          title={`Switch to ${prefs?.theme === 'dark' ? 'light' : 'dark'} theme`}>
          {prefs?.theme === 'dark' ? <Sun /> : <Moon />}
        </button>
        <AutoApprove enabled={status.data?.auto_approve} onChanged={status.refresh} />
        <ScopeSwitcher scope={scope} onSwitched={status.refresh} />
        <NavLink to="/settings" className="settings-link" aria-label="Settings" title="Settings"><Settings /></NavLink>
      </div>
    </header>
  )
}

function ServerState({ server, error }) {
  const label = server ? (server.online ? 'HexStrike' : 'HexStrike offline') : error ? 'Backend offline' : 'Connecting…'
  return (
    <span className="link-state" role="status" title={server?.online ? 'HexStrike is online' : server?.error ?? error ?? undefined}>
      <b className={`dot ${server?.online ? 'on' : server || error ? 'off' : ''}`} /> {label}
    </span>
  )
}

/** A small circular usage meter for the navbar. Shows a dash while there is no reading. */
function NavMeter({ label, name = label, value, tone }) {
  const known = value != null
  const percent = Math.max(0, Math.min(100, Math.round(value ?? 0)))
  const R = 9
  const C = 2 * Math.PI * R
  return (
    <div className={`nav-meter ${tone}`} title={known ? `${name}: ${percent}% used` : `${name}: no reading`}
      {...(known && { role: 'meter', 'aria-label': name, 'aria-valuenow': percent, 'aria-valuemin': 0, 'aria-valuemax': 100 })}>
      <svg className="nav-ring" viewBox="0 0 24 24" aria-hidden="true">
        <circle className="nav-ring-track" cx="12" cy="12" r={R} />
        <circle className="nav-ring-fill" cx="12" cy="12" r={R} transform="rotate(-90 12 12)"
          style={{ strokeDasharray: C, strokeDashoffset: known ? C * (1 - percent / 100) : C }} />
      </svg>
      <span className="nav-meter-text"><span>{label}</span><strong>{known ? `${percent}%` : '–'}</strong></span>
    </div>
  )
}

function Tokens({ used }) {
  const total = used && used.input + used.output + used.cache_read + used.cache_write
  const detail = used && [
    `Total used by AutoPen with ${used.key}`,
    `Input: ${used.input.toLocaleString()}`,
    `Output: ${used.output.toLocaleString()}`,
    `Cache read: ${used.cache_read.toLocaleString()}`,
    `Cache write: ${used.cache_write.toLocaleString()}`,
  ].join('\n')
  return (
    <div className="meter tokens" title={detail}>
      <span>Tokens</span>
      <strong>{used ? total.toLocaleString() : '–'}</strong>
    </div>
  )
}
