import { Bug, Download, ExternalLink, Files, Radar, Trash2 } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import MoreList from '../components/MoreList.jsx'
import { Notice, Panel } from '../components/ui.jsx'
import { del, get } from '../lib/api.js'
import { date } from '../lib/format.js'
import { useToast } from '../lib/toast.jsx'

/** Every saved report across all scopes: network scans and web tests, newest first.
 *  Read-only — it only links to reports the other pages already produced. */
export default function Reports() {
  const toast = useToast()
  const [reports, setReports] = useState(null)
  const [error, setError] = useState('')
  const [confirming, setConfirming] = useState(null)

  const load = useCallback(async () => {
    try {
      const scopes = await get('/scopes')
      const perScope = await Promise.all(scopes.map(async (s) => {
        const [scans, webtests] = await Promise.all([
          get(`/scopes/${s.id}/scans`).catch(() => []),
          get(`/scopes/${s.id}/webtests`).catch(() => []),
        ])
        const fromScans = scans.filter((x) => x.has_report).map((x) => ({
          key: `scan-${x.id}`, id: x.id, kind: 'network', label: 'Network scan', scope: s.name,
          target: x.target, at: x.started_at, severities: x.severities,
          url: `/api/scans/${x.id}/report`, deleteUrl: `/scans/${x.id}/report`,
        }))
        const fromWeb = webtests.filter((x) => x.report).map((x) => ({
          key: `web-${x.id}`, id: x.id, kind: 'web', label: 'Web test', scope: s.name,
          target: x.target || x.title, at: x.report.created_at, severities: x.report.severities,
          url: `/api/chats/${x.id}/report`, deleteUrl: `/chats/${x.id}/report`,
        }))
        return [...fromScans, ...fromWeb]
      }))
      setReports(perScope.flat().sort((a, b) => b.at - a.at))
      setError('')
    } catch (e) {
      setError(e.message)
    }
  }, [])

  useEffect(() => {
    load()
    const timer = setInterval(load, 8000)
    return () => clearInterval(timer)
  }, [load])

  const removeReport = async (report) => {
    setConfirming(null)
    try {
      await del(report.deleteUrl)
      await load()
      toast('Report deleted', 'success')
    } catch (e) {
      setError(e.message)
      toast(e.message, 'error')
    }
  }

  const total = reports?.length ?? 0
  const web = reports?.filter((r) => r.kind === 'web').length ?? 0

  return (
    <div className="page">
      <h1>Reports</h1>
      {error && <Notice>{error}</Notice>}
      <Panel
        title="All saved reports"
        aside={reports && <span className="meta">{total} report{total === 1 ? '' : 's'} · {total - web} network · {web} web</span>}
      >
        {!reports && <p className="empty">Loading…</p>}
        {reports && total === 0 && (
          <p className="empty">No reports yet. Run a network scan or a web test, then save its report here.</p>
        )}
        <MoreList items={reports ?? []} className="rows reports-list" limit={8} noun="report"
          render={(r) => (
            <li key={r.key}>
              <span className={`tag ${r.kind === 'web' ? 'violet' : 'teal'}`}>
                {r.kind === 'web' ? <Bug /> : <Radar />} {r.label}
              </span>
              <a className="report-open" href={r.url} target="_blank" rel="noreferrer">
                <code>{r.target}</code>
                <span className="meta">{r.scope} · {date(r.at)}</span>
              </a>
              <Severities counts={r.severities} />
              <span className="report-actions">
                <a className="button" href={r.url} target="_blank" rel="noreferrer"><ExternalLink /> Open</a>
                <a className="button" href={`${r.url}?download=true`}><Download /> Download</a>
                {confirming === r.key ? (
                  <button className="danger" autoFocus onBlur={() => setConfirming(null)} onClick={() => removeReport(r)}>
                    Delete report?
                  </button>
                ) : (
                  <button className="icon danger" aria-label={`Delete ${r.label} report of ${r.target}`} onClick={() => setConfirming(r.key)}>
                    <Trash2 />
                  </button>
                )}
              </span>
            </li>
          )} />
        {reports && total > 0 && (
          <p className="hint reports-foot"><Files /> Reports are self-contained HTML pages saved in each scope folder. Open views them here; Download saves a copy.</p>
        )}
      </Panel>
    </div>
  )
}

function Severities({ counts }) {
  const found = Object.entries(counts || {}).filter(([, n]) => n > 0)
  if (!found.length) return <span className="severities"><span className="info">no findings</span></span>
  return <span className="severities">{found.map(([level, n]) => <span key={level} className={level}>{n} {level}</span>)}</span>
}
