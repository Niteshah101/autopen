import { RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { get } from '../lib/api.js'
import MoreList from './MoreList.jsx'
import { Notice, Panel } from './ui.jsx'

const title = (name) => {
  const text = name.replace('_', ' ')
  return text === 'api' || text === 'osint' ? text.toUpperCase() : text[0].toUpperCase() + text.slice(1)
}

export default function ToolInventory({ online }) {
  const [tools, setTools] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [view, setView] = useState('installed')
  const [filter, setFilter] = useState('')

  const load = useCallback(async (refresh) => {
    setBusy(true)
    setError('')
    try {
      setTools(await get(`/tools${refresh ? '?refresh=true' : ''}`))
    } catch (e) {
      setError(e.message)
    }
    setBusy(false)
  }, [])

  useEffect(() => {
    if (online) load(false)
  }, [online, load])

  return (
    <Panel
      title="Tools on HexStrike"
      className="wide"
      aside={
        <button disabled={busy || !online} onClick={() => load(true)}>
          <RefreshCw className={busy ? 'spin' : ''} /> Scan again
        </button>
      }
    >
      {error && <Notice>{error}</Notice>}
      {!tools && !error && <p className="empty">{online ? 'Checking which tools are installed…' : 'Available when HexStrike is online.'}</p>}
      {tools && (
        <div className="inventory">
          <ul className="categories">
            {Object.entries(tools.categories).map(([name, { available, total }]) => (
              <li key={name}>
                <span>{title(name)}</span>
                <span className="track" aria-hidden="true"><i style={{ width: `${(available / total) * 100}%` }} /></span>
                <span className="count">{available} of {total}</span>
              </li>
            ))}
          </ul>
          <div>
            <div className="inventory-controls">
              <div className="tabs" role="group" aria-label="Filter tools">
                {['installed', 'missing'].map((v) => (
                  <button key={v} aria-pressed={view === v} onClick={() => setView(v)}>
                    {title(v)} ({tools[v].length})
                  </button>
                ))}
              </div>
              <input className="tool-filter" value={filter} onChange={(e) => setFilter(e.target.value)}
                placeholder="Filter…" aria-label="Filter tools by name" spellCheck={false} autoComplete="off" />
            </div>
            {(() => {
              const shown = tools[view].filter((name) => name.toLowerCase().includes(filter.trim().toLowerCase()))
              if (shown.length === 0) return <p className="empty">No tools match “{filter}”.</p>
              return <MoreList items={shown} className={`chips ${view}`} limit={24} noun="tool" reset={`${view}-${filter}`}
                render={(name) => <li key={name}>{name}</li>} />
            })()}
          </div>
        </div>
      )}
    </Panel>
  )
}
