import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { del, get, post, postStream } from './api.js'

const ChatContext = createContext(null)
export const useChat = () => useContext(ChatContext)

/**
 * Lives above the router, so a reply keeps streaming while you visit other pages.
 * Only chats that belong to the active scope are shown.
 * onStep is called after each reply and command, to update the token count at once.
 */
export function ChatProvider({ scopeId, onStep, children }) {
  const [list, setList] = useState({ scopeId: null, chats: [] })
  const [current, setChat] = useState(null)
  const chats = list.scopeId === scopeId ? list.chats : []
  const chat = current?.scope_id === scopeId ? current : null
  const [draft, setDraft] = useState('')
  const [live, setLive] = useState('') // reply text received so far
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const abort = useRef(null)

  const loadChats = useCallback(async () => {
    if (!scopeId) return
    try {
      setList({ scopeId, chats: await get(`/scopes/${scopeId}/chats`) })
    } catch (e) {
      setError(e.message)
    }
  }, [scopeId])

  useEffect(() => {
    setError('')
    loadChats()
  }, [loadChats])

  const stream = useCallback(async (id, path, body) => {
    const controller = new AbortController()
    abort.current = controller
    setBusy(true)
    setError('')
    setLive('')
    try {
      await postStream(`/chats/${id}/${path}`, body, (event) => {
        if (event.type === 'delta') setLive((text) => text + event.text)
        if (event.type === 'state') {
          setChat(event.chat)
          setLive('')
          onStep()
        }
        if (event.type === 'error') {
          setError(event.text)
          setLive('')
          if (event.draft) setDraft(event.draft)
        }
      }, controller.signal)
    } catch (e) {
      if (e.name !== 'AbortError') setError(e.message)
      // Give the backend a moment to record what was cut off.
      await new Promise((resolve) => setTimeout(resolve, 300))
      await get(`/chats/${id}`).then(setChat, () => {})
    } finally {
      setLive('')
      setBusy(false)
      loadChats()
      onStep()
    }
  }, [loadChats, onStep])

  const send = useCallback(async (text) => {
    setError('')
    setBusy(true)
    try {
      const target = chat ?? (await post(`/scopes/${scopeId}/chats`))
      setChat(target)
      setDraft('')
      await stream(target.id, 'messages', { text })
    } catch (e) {
      setError(e.message)
      setBusy(false)
    }
  }, [chat, scopeId, stream])

  const value = useMemo(() => ({
    chats, chat, draft, live, busy, error, setDraft, send,
    stop: () => abort.current?.abort(),
    decide: (decision) => stream(chat.id, 'decision', decision),
    startNew: () => {
      setChat(null)
      setError('')
    },
    open: async (id) => {
      setError('')
      try {
        setChat(await get(`/chats/${id}`))
      } catch (e) {
        setError(e.message)
        loadChats()
      }
    },
    remove: async (id) => {
      try {
        await del(`/chats/${id}`)
        if (chat?.id === id) setChat(null)
      } catch (e) {
        setError(e.message)
      }
      loadChats()
    },
  }), [list, current, scopeId, draft, live, busy, error, send, stream, loadChats])

  return <ChatContext.Provider value={value}>{children}</ChatContext.Provider>
}
