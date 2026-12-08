import { CornerDownLeft } from 'lucide-react'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import MoreList from '../components/MoreList.jsx'
import ProcessList from '../components/ProcessList.jsx'
import { Notice, Panel, RunMeta, RunStatus, SavedOutput } from '../components/ui.jsx'
import { post } from '../lib/api.js'
import { source } from '../lib/format.js'
import { usePoll } from '../lib/usePoll.js'

export default function Console({ status, scope }) {
  const runs = usePoll(scope && `/scopes/${scope.id}/runs`, 1500)
  const [params, setParams] = useSearchParams()
  const [command, setCommand] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const list = runs.data ?? []
  const selected = list.find((r) => r.id === params.get('run')) ?? list[0]
  const select = (id) => setParams({ run: id }, { replace: true })

  const submit = async (event) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const run = await post(`/scopes/${scope.id}/runs`, { command })
      setCommand('')
      await runs.refresh()
      select(run.id)
    } catch (e) {
      setError(e.message)
    }
    setBusy(false)
  }

  return (
    <div className="page">
      <h1>Console</h1>
      <form className="prompt" onSubmit={submit}>
        <span aria-hidden="true">&gt;</span>
        <input
          autoFocus aria-label="Command" placeholder="Type a command, for example nmap -T4 -F and a target in scope" spellCheck={false} autoComplete="off"
          value={command} onChange={(e) => { setCommand(e.target.value); setError('') }}
        />
        <button className="primary" disabled={busy || !scope || !command.trim()}><CornerDownLeft /> Run</button>
      </form>
      {(error || runs.error) && <Notice>{error || runs.error}</Notice>}

      <Panel title="Running now"><ProcessList status={status} /></Panel>

      <div className="history">
        <Panel title={scope ? `History of ${scope.name}` : 'History'}>
          {runs.data?.length === 0 && <p className="empty">No commands in this scope yet. They are saved in <code>{scope.path}</code>.</p>}
          <MoreList items={list} limit={8} noun="command" reset={scope?.id}
            render={(run) => (
              <li key={run.id}>
                <button className="recent" aria-pressed={run.id === selected?.id} onClick={() => select(run.id)}>
                  <code>{run.command}</code>
                  <span><RunStatus status={run.status} /> <span className="meta">{source(run)}</span></span>
                </button>
              </li>
            )} />
        </Panel>
        {selected && (
          <Panel title="Output" aside={<RunMeta run={selected} />}>
            <code className="line">{selected.command}</code>
            <SavedOutput run={selected} />
          </Panel>
        )}
      </div>
    </div>
  )
}
