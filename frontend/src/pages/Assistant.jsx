import { ArrowUp, PanelLeftClose, PanelLeftOpen, Plus, Square, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import Markdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import CommandCard from '../components/CommandCard.jsx'
import { Notice } from '../components/ui.jsx'
import { useChat } from '../lib/chat.jsx'

const starters = (scope) => [
  `Suggest a quick first scan of ${scope.rules[0]} and explain it`,
  `Plan the recon phase for ${scope.name}`,
  'How should I approach a SQL injection lab?',
]

const PANEL = 'autopen.chats' // remembers the choice in this browser

export default function Assistant({ status, scope }) {
  const { chats, chat, draft, live, busy, error, setDraft, send, stop, decide, startNew, open, remove } = useChat()
  const [confirming, setConfirming] = useState(null) // chat id waiting for a second click
  const [panel, setPanel] = useState(() => {
    const saved = localStorage.getItem(PANEL)
    return saved ? saved === 'open' : window.innerWidth > 900
  })
  const togglePanel = () => {
    localStorage.setItem(PANEL, panel ? 'closed' : 'open')
    setPanel(!panel)
  }
  const log = useRef(null)
  const input = useRef(null)
  const follow = useRef(true)
  const items = chat?.items ?? []
  const last = items.at(-1)
  const executing = last?.type === 'command' && last.run?.status === 'running'

  // Follow new text unless the reader has scrolled up.
  useEffect(() => {
    if (follow.current && log.current) log.current.scrollTop = log.current.scrollHeight
  }, [items, live, busy, error])

  useEffect(() => {
    follow.current = true
  }, [chat?.id])

  useEffect(() => {
    const box = input.current
    box.style.height = 'auto'
    box.style.height = `${box.scrollHeight + 1}px` // +1: scrollHeight is rounded down
  }, [draft])

  const canSend = !busy && !chat?.pending && draft.trim()
  const submit = (event) => {
    event.preventDefault()
    if (!canSend) return
    follow.current = true
    send(draft.trim())
  }

  return (
    <div className={`assistant ${panel ? '' : 'wide'}`}>
      <aside className="chats" id="chats" aria-label="Chats" hidden={!panel}>
        <button disabled={busy} onClick={() => { startNew(); input.current.focus() }}><Plus /> New chat</button>
        <ul>
          {chats.map((c) => (
            <li key={c.id} className={c.id === chat?.id ? 'current' : ''}>
              <button disabled={busy} title={c.title} onClick={() => open(c.id)}>{c.title}</button>
              {confirming === c.id ? (
                <button className="red" autoFocus disabled={busy} onBlur={() => setConfirming(null)} onClick={() => remove(c.id)}>Delete?</button>
              ) : (
                <button className="icon" disabled={busy} aria-label={`Delete chat: ${c.title}`} onClick={() => setConfirming(c.id)}><Trash2 /></button>
              )}
            </li>
          ))}
        </ul>
      </aside>

      <section className="conversation">
        <button
          className="icon panel-toggle" aria-expanded={panel} aria-controls="chats"
          aria-label={panel ? 'Hide chats' : 'Show chats'} title={panel ? 'Hide chats' : 'Show chats'} onClick={togglePanel}
        >
          {panel ? <PanelLeftClose /> : <PanelLeftOpen />}
        </button>
        <div
          className="log" ref={log}
          onScroll={({ currentTarget: t }) => { follow.current = t.scrollHeight - t.scrollTop - t.clientHeight < 60 }}
        >
          {items.length === 0 && !busy && (
            <div className="welcome">
              <h1>What are we testing?</h1>
              <p>
                Claude can suggest commands for HexStrike. {status.data?.auto_approve
                  ? 'Auto-approve is on, so in-scope commands run without asking.'
                  : 'Nothing runs until you approve it.'}
              </p>
              {scope && starters(scope).map((text) => (
                <button key={text} onClick={() => { setDraft(text); input.current.focus() }}>{text}</button>
              ))}
            </div>
          )}
          {items.map((item, i) => <Item key={item.tool_use_id ?? i} item={item} scopeId={chat.scope_id} busy={busy} onDecide={decide} />)}
          {live && <Reply text={live} />}
          {busy && !live && (
            <p className="working" role="status">{executing ? 'Running on HexStrike…' : 'Claude is thinking…'}</p>
          )}
          {error && <Notice>{error}</Notice>}
        </div>

        <form className="composer" onSubmit={submit}>
          <textarea
            ref={input} rows={1} autoFocus aria-label="Message"
            placeholder={chat?.pending ? 'Approve or reject the command above to continue' : 'Ask Claude about your target'}
            disabled={chat?.pending && !busy}
            value={draft} onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) submit(e) }}
          />
          {busy && !executing ? (
            <button type="button" className="icon" aria-label="Stop reply" onClick={stop}><Square /></button>
          ) : (
            <button className="primary icon" aria-label="Send" disabled={!canSend}><ArrowUp /></button>
          )}
        </form>
        <p className="footnote">{status.data?.model ?? 'Claude'} · Enter to send, Shift+Enter for a new line</p>
      </section>
    </div>
  )
}

function Item({ item, scopeId, busy, onDecide }) {
  if (item.type === 'user') return <div className="user">{item.text}</div>
  if (item.type === 'command') return <CommandCard item={item} scopeId={scopeId} busy={busy} onDecide={onDecide} />
  if (item.type === 'lookup') {
    return (
      <p className="meta lookup">
        Claude {item.find.length ? `searched for ${item.find.map((t) => `"${t}"`).join(', ')} in` : 'read more of'} the
        saved output{item.command && <> of <code>{item.command}</code></>}
      </p>
    )
  }
  return <Reply text={item.text} stopped={item.stopped} />
}

// Replies can quote text from a target, so images (which would load by
// themselves and leak requests) are shown as text only.
const components = {
  a: ({ href, children }) => <a href={href} target="_blank" rel="noreferrer noopener">{children}</a>,
  img: ({ alt, src }) => <span>[image: {alt || src}]</span>,
  table: ({ children }) => <div className="table"><table>{children}</table></div>,
}

function Reply({ text, stopped }) {
  return (
    <div className="reply">
      <Markdown remarkPlugins={[remarkGfm]} components={components}>{text}</Markdown>
      {stopped && <p className="meta">Reply was cut off.</p>}
    </div>
  )
}
