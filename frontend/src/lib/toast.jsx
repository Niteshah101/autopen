import { CircleCheck, CircleX, Info, X } from 'lucide-react'
import { createContext, useCallback, useContext, useRef, useState } from 'react'
import { createPortal } from 'react-dom'

/** Tiny corner notifications. useToast() returns toast(message, type) where type is
 *  'success' | 'error' | 'info'. No dependencies; rendered into document.body. */
const ToastContext = createContext(() => {})
export const useToast = () => useContext(ToastContext)

const ICON = { success: CircleCheck, error: CircleX, info: Info }

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([])
  const nextId = useRef(0)

  const remove = useCallback((key) => setToasts((list) => list.filter((t) => t.key !== key)), [])
  const toast = useCallback((message, type = 'info', ms = 4000) => {
    const key = ++nextId.current
    setToasts((list) => [...list.slice(-4), { key, message, type }])
    if (ms) setTimeout(() => remove(key), ms)
    return key
  }, [remove])

  return (
    <ToastContext.Provider value={toast}>
      {children}
      {createPortal(
        <div className="toasts" role="status" aria-live="polite">
          {toasts.map((t) => {
            const Icon = ICON[t.type] ?? Info
            return (
              <div key={t.key} className={`toast ${t.type}`}>
                <Icon /> <span>{t.message}</span>
                <button className="icon" aria-label="Dismiss" onClick={() => remove(t.key)}><X /></button>
              </div>
            )
          })}
        </div>,
        document.body,
      )}
    </ToastContext.Provider>
  )
}
