import { Cpu, Folder, FolderOpen, MessageSquare, Plus } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import KeyList from '../components/KeyList.jsx'
import MoreList from '../components/MoreList.jsx'
import ScopeForm from '../components/ScopeForm.jsx'
import { Notice, Panel, RunMeta, RunStatus, SavedOutput } from '../components/ui.jsx'
import { get, post, put } from '../lib/api.js'
import { useChat } from '../lib/chat.jsx'
import { useToast } from '../lib/toast.jsx'
import { date, source } from '../lib/format.js'
import { usePoll } from '../lib/usePoll.js'

export default function Settings({ active, onChanged }) {
  const { scopeId } = useParams()
  const navigate = useNavigate()
  const scopes = usePoll('/scopes', 4000)
  const creating = scopeId === 'new'
  const selected = scopes.data?.find((s) => s.id === (scopeId ?? active?.id))

  const saved = async (scope) => {
    await Promise.all([scopes.refresh(), onChanged()])
    navigate(`/settings/${scope.id}`, { replace: true })
  }

  return (
    <div className="page">
      <h1>Settings</h1>
      {scopes.error && <Notice>{scopes.error}</Notice>}
      <div className="settings-ai">
        <ModelSettings onChanged={onChanged} />
        <Panel title="API keys"><KeyList showAdd /></Panel>
      </div>
      <div className="folders">
        <Panel title="Scope folders" aside={<Link className="button" to="/settings/new"><Plus /> New scope</Link>}>
          <ul className="rows">
            {scopes.data?.map((s) => {
              const current = !creating && s.id === selected?.id
              const Icon = current ? FolderOpen : Folder
              return (
                <li key={s.id}>
                  <Link className="folder" to={`/settings/${s.id}`} aria-current={current ? 'page' : undefined}>
                    <Icon className={s.id === active?.id ? 'teal' : 'dim'} />
                    <span>
                      <strong>{s.name}</strong>
                      <span className="meta">{count(s.commands, 'command')}, {count(s.chats, 'chat')}</span>
                    </span>
                    {s.id === active?.id && <em className="badge teal">In use</em>}
                  </Link>
                </li>
              )
            })}
          </ul>
        </Panel>

        {creating && (
          <Panel title="New scope">
            <ScopeForm key="new" onSaved={saved} onCancel={() => navigate('/settings')} />
          </Panel>
        )}
        {!creating && selected && (
          <ScopeFolder key={selected.id} scope={selected} isActive={selected.id === active?.id} onSaved={saved} onChanged={onChanged} />
        )}
        {!creating && scopes.data && scopeId && !selected && <p className="empty">This scope folder no longer exists.</p>}
      </div>
    </div>
  )
}

const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`

function ModelSettings({ onChanged }) {
  const toast = useToast()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)

  useEffect(() => { get('/settings').then(setData, (e) => setError(e.message)) }, [])

  const save = async (patch) => {
    setSaving(true)
    setError('')
    try {
      setData(await put('/settings', patch))
      onChanged() // refresh the navbar's model label at once
      toast(patch.model ? 'Model updated' : 'Effort updated', 'success')
    } catch (e) {
      setError(e.message)
      toast(e.message, 'error')
    }
    setSaving(false)
  }

  const current = data?.models.find((m) => m.id === data.model)
  return (
    <Panel title="AI model" aside={<Cpu className="dim" />}>
      {error && <Notice>{error}</Notice>}
      {!data ? <p className="empty">Loading…</p> : (
        <div className="model-settings">
          <label className="field">
            <span>Model</span>
            <select value={data.model} disabled={saving} onChange={(e) => save({ model: e.target.value })}>
              {data.models.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
            </select>
          </label>
          {current?.about && <p className="hint">{current.about}</p>}
          <label className="field">
            <span>Reasoning effort</span>
            <select value={data.effort} disabled={saving} onChange={(e) => save({ effort: e.target.value })}>
              {data.efforts.map((x) => <option key={x} value={x}>{x[0].toUpperCase() + x.slice(1)}</option>)}
            </select>
          </label>
          <p className="hint">
            Higher effort means more thinking — better answers, more tokens. This applies to new chats, scans and web
            tests; a chat already open keeps the model it started with. Default from <code>.env</code>: {data.default_model}.
          </p>
        </div>
      )}
    </Panel>
  )
}

function ScopeFolder({ scope, isActive, onSaved, onChanged }) {
  const navigate = useNavigate()
  const { busy, open } = useChat()
  const runs = usePoll(`/scopes/${scope.id}/runs`, 3000)
  const chats = usePoll(`/scopes/${scope.id}/chats`, 5000)
  const [tab, setTab] = useState('commands')
  const [error, setError] = useState('')

  const use = async () => {
    setError('')
    try {
      await post(`/scopes/${scope.id}/activate`)
      await onChanged()
      return true
    } catch (e) {
      setError(e.message)
      return false
    }
  }

  // A chat always runs under its own scope, so opening one switches to it.
  const openChat = async (id) => {
    if (!isActive && !(await use())) return
    await open(id)
    navigate('/assistant')
  }

  return (
    <div className="folder-detail">
      <Panel
        title={scope.name}
        aside={isActive ? <em className="badge teal">In use</em> : <button disabled={busy} onClick={use}>Use this scope</button>}
      >
        {error && <Notice>{error}</Notice>}
        <ScopeForm scope={scope} onSaved={onSaved} />
      </Panel>

      <Panel title="History" aside={<code className="meta">{scope.path}</code>}>
        <div className="tabs" role="group" aria-label="Show">
          <button aria-pressed={tab === 'commands'} onClick={() => setTab('commands')}>Commands ({scope.commands})</button>
          <button aria-pressed={tab === 'chats'} onClick={() => setTab('chats')}>Chats ({scope.chats})</button>
        </div>
        {(runs.error || chats.error) && <Notice>{runs.error || chats.error}</Notice>}
        {tab === 'commands' && (
          <>
            {runs.data?.length === 0 && <p className="empty">No commands have run in this scope.</p>}
            <MoreList items={runs.data ?? []} limit={6} noun="command" reset={`${scope.id}-commands`}
              render={(run) => <li key={run.id}><SavedRun run={run} /></li>} />
          </>
        )}
        {tab === 'chats' && (
          <>
            {chats.data?.length === 0 && <p className="empty">No chats in this scope.</p>}
            <MoreList items={chats.data ?? []} limit={6} noun="chat" reset={`${scope.id}-chats`}
              render={(chat) => (
                <li key={chat.id} className="process">
                  <div>
                    <span>{chat.title}</span>
                    <span className="meta">{date(chat.created_at)}</span>
                  </div>
                  <button disabled={busy} onClick={() => openChat(chat.id)}>
                    <MessageSquare /> {isActive ? 'Open' : 'Switch scope and open'}
                  </button>
                </li>
              )} />
          </>
        )}
      </Panel>
    </div>
  )
}

function SavedRun({ run }) {
  const [open, setOpen] = useState(false)
  return (
    <details className="saved-run" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>
        <code>{run.command}</code>
        <span>
          <RunStatus status={run.status} />
          <RunMeta run={run} />
          <span className="meta">{source(run)}</span>
        </span>
      </summary>
      {open && <SavedOutput run={run} />}
    </details>
  )
}
