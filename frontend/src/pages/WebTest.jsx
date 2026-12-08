import { ArrowUp, Bug, Circle, CircleCheck, CircleMinus, Download, ExternalLink, FileText, Key, LoaderCircle, Plus, Square } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import Markdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { Link, useNavigate, useParams } from 'react-router-dom'
import CommandCard from '../components/CommandCard.jsx'
import MoreList from '../components/MoreList.jsx'
import { Notice, Panel } from '../components/ui.jsx'
import { del, get, post, postStream } from '../lib/api.js'
import { date, duration } from '../lib/format.js'
import { usePoll } from '../lib/usePoll.js'

const PHASE_STATE = {
  waiting: [Circle, 'dim', 'Waiting'],
  running: [LoaderCircle, 'teal spin', 'In progress'],
  done: [CircleCheck, 'teal', 'Done'],
  skipped: [CircleMinus, 'dim', 'Skipped'],
}

function clock(seconds) {
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return `${s}s`
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
}

// Kept in step with WEB_CHECKS in backend/chat.py.
const CHECKS = [
  ['sqli', 'SQL injection', 'Database queries built from your input.'],
  ['xss', 'Cross-site scripting (XSS)', 'Pages that reflect your input back unsafely.'],
  ['auth', 'Broken authentication', 'Weak logins, default passwords, missing access control.'],
  ['lfi', 'Local file inclusion (LFI)', 'Pages tricked into loading local files.'],
  ['traversal', 'Path traversal', 'Reaching files outside the web folder with ../'],
  ['cmdi', 'Command injection', 'Input that reaches a system shell.'],
  ['discovery', 'Content & misconfiguration', 'Hidden files, the server stack, exposed settings.'],
]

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

/** A Claude-driven web application test. Claude picks and runs the tools; every command still
 *  passes the scope guard and your approval (or auto-approve), exactly like the Assistant. */
export default function WebTest({ scope, status }) {
  const { chatId } = useParams()
  const navigate = useNavigate()
  const list = usePoll(scope && `/scopes/${scope.id}/webtests`, 4000)
  const tests = list.data ?? []

  const [detail, setDetail] = useState(null)
  const [live, setLive] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const abort = useRef(null)
  const session = detail?.id === chatId ? detail : null

  // Load the chosen test when it changes and nothing is streaming.
  useEffect(() => {
    if (!chatId || busy) return
    let current = true
    get(`/chats/${chatId}`).then((c) => current && setDetail(c), (e) => current && setError(e.message))
    return () => { current = false }
  }, [chatId]) // eslint-disable-line react-hooks/exhaustive-deps

  const stream = useCallback(async (path, body, id) => {
    const controller = new AbortController()
    abort.current = controller
    setBusy(true)
    setError('')
    setLive('')
    let chatPath = id
    try {
      await postStream(`${path}`, body, (event) => {
        if (event.type === 'delta') setLive((t) => t + event.text)
        if (event.type === 'state') {
          setDetail(event.chat)
          setLive('')
          chatPath = event.chat.id
          if (!id) navigate(`/webtest/${event.chat.id}`, { replace: true })
          status.refresh()
        }
        if (event.type === 'error') { setError(event.text); setLive('') }
      }, controller.signal)
    } catch (e) {
      if (e.name !== 'AbortError') setError(e.message)
      await new Promise((r) => setTimeout(r, 300))
      if (chatPath) await get(`/chats/${chatPath}`).then(setDetail, () => {})
    } finally {
      setLive('')
      setBusy(false)
      list.refresh()
      status.refresh()
    }
  }, [navigate, list, status])

  const startTest = (config) => stream(`/scopes/${scope.id}/webtests`, config, null)
  const sendMessage = (text) => stream(`/chats/${session.id}/messages`, { text }, session.id)
  const decide = (decision) => stream(`/chats/${session.id}/decision`, decision, session.id)
  const stop = () => abort.current?.abort()

  const remove = async (id) => {
    try {
      await del(`/chats/${id}`)
      if (session?.id === id) { setDetail(null); navigate('/webtest') }
    } catch (e) { setError(e.message) }
    list.refresh()
  }

  return (
    <div className="page">
      <h1>Web application test</h1>
      {(list.error || error) && <Notice>{list.error || error}</Notice>}
      <div className={`webtest-grid ${chatId ? 'in-session' : ''}`}>
        {chatId ? (
          <>
            <div className="webtest-side">
              <Progress progress={session?.progress} />
              <SavedTests tests={tests} current={chatId} loading={!list.data} path={scope?.path} onRemove={remove} />
            </div>
            <div>
              <Session session={session} live={live} busy={busy} onSend={sendMessage} onDecide={decide}
                       onStop={stop} setDetail={setDetail} setError={setError} />
            </div>
          </>
        ) : (
          <>
            <div>
              {scope && <Launcher key={scope.id} scope={scope} busy={busy} onStart={startTest} autoApprove={status.data?.auto_approve} />}
            </div>
            <SavedTests tests={tests} current={chatId} loading={!list.data} path={scope?.path} onRemove={remove} />
          </>
        )}
      </div>
    </div>
  )
}

function Launcher({ scope, busy, onStart, autoApprove }) {
  const targets = scope.rules.filter((r) => !r.startsWith('*') && !r.includes('/'))
  const [target, setTarget] = useState(targets.length === 1 ? targets[0] : '')
  const [checks, setChecks] = useState(() => new Set(['sqli', 'xss', 'discovery']))
  const [custom, setCustom] = useState('')
  const [creds, setCreds] = useState(false)
  const [cookie, setCookie] = useState('')
  const [basicAuth, setBasicAuth] = useState('')
  const [err, setErr] = useState('')

  const toggle = (id) => setChecks((set) => {
    const next = new Set(set)
    next.has(id) ? next.delete(id) : next.add(id)
    return next
  })

  const submit = (event) => {
    event.preventDefault()
    if (!target.trim() || (checks.size === 0 && !custom.trim())) return
    setErr('')
    onStart({
      target: target.trim(), checks: [...checks], custom: custom.trim(),
      cookie: creds ? cookie.trim() : '', basic_auth: creds ? basicAuth.trim() : '',
    }).catch((e) => setErr(e.message))
  }

  return (
    <Panel title="Start a web test">
      <form onSubmit={submit} className="webtest-form">
        <p className="hint">
          Claude tests a web application on an authorized target. It chooses and runs the right tools itself;
          every command still passes the scope guard and {autoApprove ? 'runs automatically (auto-approve is on)' : 'waits for your approval'}.
        </p>
        <label className="field">
          <span>Target</span>
          <input
            aria-label="Target" placeholder="http://192.168.56.101/ or an address in scope" spellCheck={false}
            autoComplete="off" autoFocus value={target} onChange={(e) => setTarget(e.target.value)}
          />
        </label>
        {targets.length > 0 && (
          <div className="suggestions" role="group" aria-label={`Targets in ${scope.name}`}>
            {targets.map((t) => (
              <button key={t} type="button" onClick={() => setTarget(`http://${t}/`)}>http://{t}/</button>
            ))}
          </div>
        )}
        <fieldset className="checks">
          <legend>What should Claude check for?</legend>
          {CHECKS.map(([id, label, hint]) => (
            <label key={id} className={`check ${checks.has(id) ? 'on' : ''}`}>
              <input type="checkbox" checked={checks.has(id)} onChange={() => toggle(id)} />
              <span><strong>{label}</strong><span className="dim">{hint}</span></span>
            </label>
          ))}
        </fieldset>
        <label className="field">
          <span>Custom check <span className="dim">(optional)</span></span>
          <textarea
            rows={2} spellCheck={false} placeholder="e.g. look for exposed .git folders, or test the file upload form"
            value={custom} onChange={(e) => setCustom(e.target.value)}
          />
        </label>
        <button type="button" className="link-button" onClick={() => setCreds(!creds)}>
          <Key /> {creds ? 'Hide credentials' : 'Add credentials (optional)'}
        </button>
        {creds && (
          <div className="creds">
            <p className="hint">For authenticated testing of your lab. Claude passes these to tools that accept them. They are saved with this test.</p>
            <label className="field">
              <span>Session cookie</span>
              <input spellCheck={false} autoComplete="off" placeholder="PHPSESSID=…; security=low"
                     value={cookie} onChange={(e) => setCookie(e.target.value)} />
            </label>
            <label className="field">
              <span>Login (user:pass)</span>
              <input spellCheck={false} autoComplete="off" placeholder="admin:password"
                     value={basicAuth} onChange={(e) => setBasicAuth(e.target.value)} />
            </label>
          </div>
        )}
        {err && <Notice>{err}</Notice>}
        <div className="actions">
          <button className="primary" disabled={busy || !target.trim() || (checks.size === 0 && !custom.trim())}>
            <Bug /> Start web test
          </button>
        </div>
        <p className="hint">Test only applications you are allowed to test. The findings are sent to Claude, which writes the report.</p>
      </form>
    </Panel>
  )
}

function Session({ session, live, busy, onSend, onDecide, onStop, setDetail, setError }) {
  const log = useRef(null)
  const follow = useRef(true)
  const [draft, setDraft] = useState('')
  const [saving, setSaving] = useState(false)
  const items = session?.items ?? []

  useEffect(() => {
    if (follow.current && log.current) log.current.scrollTop = log.current.scrollHeight
  }, [items, live, busy])

  if (!session) return <Panel title="Web test"><p className="empty">Loading…</p></Panel>

  const report = `/api/chats/${session.id}/report`
  const hasRun = session.commands > 0
  const saveReport = async () => {
    setSaving(true)
    setError('')
    try {
      setDetail(await post(`/chats/${session.id}/report`))
    } catch (e) { setError(e.message) }
    setSaving(false)
  }

  const submit = (event) => {
    event.preventDefault()
    if (busy || session.pending || !draft.trim()) return
    follow.current = true
    onSend(draft.trim())
    setDraft('')
  }

  return (
    <Panel
      title={session.report ? `Report for ${session.target}` : session.target}
      aside={(
        <div className="actions">
          {busy ? (
            <button className="danger" onClick={onStop}><Square /> Stop</button>
          ) : (
            <Link className="button" to="/webtest"><Plus /> New test</Link>
          )}
          {!busy && hasRun && (
            <button className="button" disabled={saving} onClick={saveReport}>
              {saving ? <LoaderCircle className="spin" /> : <FileText />} {session.report ? 'Rebuild report' : 'Save report'}
            </button>
          )}
          {session.report && (
            <>
              <a className="button" href={report} target="_blank" rel="noreferrer"><ExternalLink /> Open</a>
              <a className="button" href={`${report}?download=true`}><Download /> Download</a>
            </>
          )}
        </div>
      )}
    >
      {session.report && (
        <iframe className="report-frame" title={`Report for ${session.target}`} src={report}
                sandbox="allow-popups allow-popups-to-escape-sandbox" />
      )}
      <div className="log webtest-log" ref={log}
           onScroll={({ currentTarget: t }) => { follow.current = t.scrollHeight - t.scrollTop - t.clientHeight < 60 }}>
        {items.map((item, i) => <Item key={item.tool_use_id ?? i} item={item} scopeId={session.scope_id} busy={busy} onDecide={onDecide} />)}
        {live && <Reply text={live} />}
        {busy && !live && <p className="working" role="status">Claude is working…</p>}
        {!busy && !session.pending && hasRun && !session.report && (
          <p className="hint">When you are satisfied, save the report above. You can also tell Claude what to check next.</p>
        )}
      </div>
      <form className="composer" onSubmit={submit}>
        <textarea
          rows={1} aria-label="Message to Claude"
          placeholder={session.pending ? 'Approve or reject the command above to continue' : 'Steer the test, e.g. "also check the login form"'}
          disabled={session.pending && !busy}
          value={draft} onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) submit(e) }}
        />
        <button className="primary icon" aria-label="Send" disabled={busy || session.pending || !draft.trim()}><ArrowUp /></button>
      </form>
    </Panel>
  )
}

function Item({ item, scopeId, busy, onDecide }) {
  if (item.type === 'user') return <div className="user">{item.text}</div>
  if (item.type === 'command') {
    // The reason carries a [phase] tag for the progress tracker; hide it from the operator.
    const clean = { ...item, reason: (item.reason || '').replace(/^\s*\[\w+\]\s*/, '') }
    return <CommandCard item={clean} scopeId={scopeId} busy={busy} onDecide={onDecide} />
  }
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

function Progress({ progress }) {
  if (!progress) return <Panel title="Progress" className="progress-panel"><p className="empty">Starting…</p></Panel>
  const { plan, done, total, percent, remaining, elapsed, active } = progress
  return (
    <Panel title="Progress" className="progress-panel" aside={<span className="meta">{done} of {total}</span>}>
      <ProgressRing percent={percent} remaining={remaining} active={active} />
      <ol className="rows steps" style={{ listStyle: 'none', padding: 0 }}>
        {plan.map((step) => {
          const [Icon, tone, label] = PHASE_STATE[step.status] ?? PHASE_STATE.waiting
          return (
            <li key={step.id} className={step.status} aria-current={step.status === 'running' ? 'step' : undefined}>
              <Icon className={tone} aria-label={label} />
              <div>
                <strong>{step.title}</strong>
                <p className="dim">{step.about}</p>
              </div>
            </li>
          )
        })}
      </ol>
      <p className="meta ring-foot">{duration(elapsed)} so far. The estimate adjusts as Claude works.</p>
    </Panel>
  )
}

function ProgressRing({ percent, remaining, active }) {
  const [left, setLeft] = useState(remaining)
  useEffect(() => { setLeft(remaining) }, [remaining])
  useEffect(() => {
    if (!active || remaining == null) return undefined
    const timer = setInterval(() => setLeft((s) => (s == null ? s : Math.max(0, s - 1))), 1000)
    return () => clearInterval(timer)
  }, [active, remaining])

  const R = 52
  const circumference = 2 * Math.PI * R
  const pct = Math.max(0, Math.min(100, Math.round(percent || 0)))
  const showTime = active && left != null
  return (
    <div className={`ring ${active ? 'active' : ''}`} role="img"
         aria-label={showTime ? `About ${clock(left)} remaining, ${pct}% done` : `${pct}% done`}>
      <svg viewBox="0 0 120 120" width="150" height="150" aria-hidden="true">
        <circle className="ring-track" cx="60" cy="60" r={R} />
        <circle className="ring-fill" cx="60" cy="60" r={R} transform="rotate(-90 60 60)"
                style={{ strokeDasharray: circumference, strokeDashoffset: circumference * (1 - pct / 100) }} />
        {active && (
          <circle className="ring-spin" cx="60" cy="60" r={R}
                  style={{ strokeDasharray: `${circumference * 0.1} ${circumference}` }} />
        )}
      </svg>
      <div className="ring-center">
        {showTime
          ? <><strong>{clock(left)}</strong><span className="meta">time left</span></>
          : <><strong>{pct}%</strong><span className="meta">{pct === 100 ? 'complete' : 'paused'}</span></>}
      </div>
    </div>
  )
}

function SavedTests({ tests, current, loading, path, onRemove }) {
  const [confirming, setConfirming] = useState(null)
  return (
    <Panel title="Saved web tests" aside={path && <code className="meta">{path}/webtests</code>} className="saved-tests">
      {!loading && tests.length === 0 && <p className="empty">No web tests in this scope yet.</p>}
      <MoreList items={tests} limit={6} noun="test"
        render={(t) => (
          <li key={t.id} className={t.id === current ? 'current' : ''}>
            <Link className="recent" to={`/webtest/${t.id}`} aria-current={t.id === current ? 'page' : undefined}>
              <code>{t.target || t.title}</code>
              <span className="meta">{date(t.created_at)} · {t.commands} command{t.commands === 1 ? '' : 's'}{t.report ? ' · report' : ''}</span>
              {t.report && <Severities counts={t.report.severities} />}
            </Link>
            {confirming === t.id ? (
              <button className="red small" autoFocus onBlur={() => setConfirming(null)} onClick={() => onRemove(t.id)}>Delete?</button>
            ) : (
              <button className="icon small" aria-label={`Delete web test of ${t.target}`} onClick={() => setConfirming(t.id)}>×</button>
            )}
          </li>
        )} />
    </Panel>
  )
}

function Severities({ counts }) {
  const found = Object.entries(counts || {}).filter(([, n]) => n > 0)
  if (!found.length) return <span className="severities"><span className="info">no findings</span></span>
  return <span className="severities">{found.map(([level, n]) => <span key={level} className={level}>{n} {level}</span>)}</span>
}
