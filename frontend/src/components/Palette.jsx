import {
  Activity, Bug, Contrast, Files, FolderOpen, Gauge, MessageSquare, Palette as PaletteIcon,
  Plus, Radar, Search, Settings, SquareTerminal,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useNavigate } from 'react-router-dom'
import { get, post } from '../lib/api.js'
import { usePrefs } from '../lib/prefs.jsx'
import { useToast } from '../lib/toast.jsx'

/** A ⌘K / Ctrl-K command palette: jump to any page, start work, switch scope, change the look.
 *  Opened from App; closes on Escape, backdrop click, or after running an action. */
export default function Palette({ open, onClose }) {
  const navigate = useNavigate()
  const prefs = usePrefs()
  const toast = useToast()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const [scopes, setScopes] = useState([])
  const inputRef = useRef(null)

  useEffect(() => {
    if (!open) return
    setQuery('')
    setActive(0)
    get('/scopes').then(setScopes, () => {})
    const id = setTimeout(() => inputRef.current?.focus(), 20)
    return () => clearTimeout(id)
  }, [open])

  const go = (path) => () => navigate(path)
  const actions = useMemo(() => {
    const switchScope = (s) => async () => {
      try {
        await post(`/scopes/${s.id}/activate`)
        toast(`Switched to scope: ${s.name}`, 'success')
      } catch (e) {
        toast(e.message, 'error')
      }
    }
    return [
      { id: 'new-scan', label: 'New network scan', hint: 'Start', icon: Radar, run: go('/scan/new') },
      { id: 'new-web', label: 'New web test', hint: 'Start', icon: Bug, run: go('/webtest') },
      { id: 'new-chat', label: 'New chat with Claude', hint: 'Assistant', icon: MessageSquare, run: go('/assistant') },
      { id: 'go-overview', label: 'Go to Overview', hint: 'Page', icon: Activity, run: go('/') },
      { id: 'go-assistant', label: 'Go to Assistant', hint: 'Page', icon: MessageSquare, run: go('/assistant') },
      { id: 'go-scan', label: 'Go to Network scan', hint: 'Page', icon: Radar, run: go('/scan') },
      { id: 'go-web', label: 'Go to Web test', hint: 'Page', icon: Bug, run: go('/webtest') },
      { id: 'go-console', label: 'Go to Console', hint: 'Page', icon: SquareTerminal, run: go('/console') },
      { id: 'go-reports', label: 'Go to Reports', hint: 'Page', icon: Files, run: go('/reports') },
      { id: 'go-settings', label: 'Go to Settings', hint: 'Page', icon: Settings, run: go('/settings') },
      { id: 'theme', label: `Switch to ${prefs.theme === 'dark' ? 'light' : 'dark'} theme`, hint: 'Look', icon: Contrast, run: prefs.toggleTheme },
      { id: 'density', label: `Use ${prefs.density === 'comfortable' ? 'compact' : 'comfortable'} layout`, hint: 'Look', icon: Gauge, run: prefs.toggleDensity },
      ...['teal', 'violet', 'amber'].map((accent) => ({
        id: `accent-${accent}`, label: `Accent colour: ${accent}`, hint: 'Look', icon: PaletteIcon,
        run: () => prefs.set({ accent }),
      })),
      ...scopes.map((s) => ({
        id: `scope-${s.id}`, label: `Switch to scope: ${s.name}`, hint: 'Scope', icon: FolderOpen, run: switchScope(s),
      })),
    ]
  }, [scopes, prefs, navigate, toast]) // eslint-disable-line react-hooks/exhaustive-deps

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return actions
    return actions.filter((a) => `${a.label} ${a.hint}`.toLowerCase().includes(q))
  }, [actions, query])

  useEffect(() => { setActive(0) }, [query])

  if (!open) return null

  const run = (action) => {
    if (!action) return
    onClose()
    action.run()
  }

  const onKeyDown = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setActive((i) => Math.min(i + 1, filtered.length - 1)) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setActive((i) => Math.max(i - 1, 0)) }
    else if (e.key === 'Enter') { e.preventDefault(); run(filtered[active]) }
    else if (e.key === 'Escape') { e.preventDefault(); onClose() }
  }

  return createPortal(
    <div className="palette-backdrop" onMouseDown={onClose}>
      <div className="palette" role="dialog" aria-label="Command palette" onMouseDown={(e) => e.stopPropagation()}>
        <div className="palette-input">
          <Search />
          <input
            ref={inputRef} value={query} onChange={(e) => setQuery(e.target.value)} onKeyDown={onKeyDown}
            placeholder="Type a command or page…" aria-label="Command" spellCheck={false} autoComplete="off"
          />
          <kbd>Esc</kbd>
        </div>
        <ul className="palette-list">
          {filtered.length === 0 && <li className="palette-empty">No matches</li>}
          {filtered.map((a, i) => {
            const Icon = a.icon
            return (
              <li key={a.id}>
                <button
                  className={`palette-item ${i === active ? 'active' : ''}`}
                  onMouseEnter={() => setActive(i)} onClick={() => run(a)}
                >
                  <Icon /> <span>{a.label}</span> <em>{a.hint}</em>
                </button>
              </li>
            )
          })}
        </ul>
      </div>
    </div>,
    document.body,
  )
}
