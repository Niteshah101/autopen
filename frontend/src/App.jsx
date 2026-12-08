import { useEffect, useRef, useState } from 'react'
import { Navigate, Route, Routes, useNavigate } from 'react-router-dom'
import Navbar from './components/Navbar.jsx'
import Palette from './components/Palette.jsx'
import { ChatProvider } from './lib/chat.jsx'
import { PrefsProvider } from './lib/prefs.jsx'
import { ToastProvider } from './lib/toast.jsx'
import { usePoll } from './lib/usePoll.js'
import Assistant from './pages/Assistant.jsx'
import Console from './pages/Console.jsx'
import Overview from './pages/Overview.jsx'
import Reports from './pages/Reports.jsx'
import Scan from './pages/Scan.jsx'
import Settings from './pages/Settings.jsx'
import WebTest from './pages/WebTest.jsx'

// "g" then a letter jumps to a page, like many developer tools.
const GO = { o: '/', a: '/assistant', s: '/scan', w: '/webtest', c: '/console', r: '/reports', ',': '/settings' }

export default function App() {
  return (
    <PrefsProvider>
      <ToastProvider>
        <AppInner />
      </ToastProvider>
    </PrefsProvider>
  )
}

function AppInner() {
  const status = usePoll('/status', 2000)
  const navigate = useNavigate()
  // Remember the scope through a failed poll, so a hiccup does not hide the open chat.
  const [scope, setScope] = useState(null)
  const [palette, setPalette] = useState(false)
  const lastG = useRef(0)

  useEffect(() => {
    if (status.data) setScope(status.data.scope)
  }, [status.data])

  useEffect(() => {
    const editable = (el) => el && (el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName))
    const onKey = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPalette((open) => !open)
        return
      }
      if (e.metaKey || e.ctrlKey || e.altKey || editable(e.target)) return
      if (e.key === 'g') { lastG.current = Date.now(); return }
      if (Date.now() - lastG.current < 900 && GO[e.key] !== undefined) {
        lastG.current = 0
        navigate(GO[e.key])
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [navigate])

  return (
    <ChatProvider scopeId={scope?.id ?? null} onStep={status.refresh}>
      <div className="shell">
        <Navbar status={status} scope={scope} onOpenPalette={() => setPalette(true)} />
        <main>
          <Routes>
            <Route path="/" element={<Overview status={status} scope={scope} />} />
            <Route path="/assistant" element={<Assistant status={status} scope={scope} />} />
            <Route path="/scan/:scanId?" element={<Scan scope={scope} />} />
            <Route path="/webtest/:chatId?" element={<WebTest scope={scope} status={status} />} />
            <Route path="/console" element={<Console status={status} scope={scope} />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/settings/:scopeId?" element={<Settings active={scope} onChanged={status.refresh} />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </div>
      <Palette open={palette} onClose={() => setPalette(false)} />
    </ChatProvider>
  )
}
