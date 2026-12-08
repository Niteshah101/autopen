import { useCallback, useEffect, useRef, useState } from 'react'
import { get } from './api.js'

/**
 * Fetch now, then again `interval` ms after each reply. Pauses in hidden tabs.
 * A null path waits. When the path changes, data for the old path is dropped.
 */
export function usePoll(path, interval) {
  const [state, setState] = useState({ path: null, data: null, error: null })
  const current = useRef(null)

  const refresh = useCallback(async () => {
    if (!path) return
    let next
    try {
      next = { path, data: await get(path), error: null }
    } catch (error) {
      next = { path, data: null, error: error.message }
    }
    if (current.current === path) setState(next)
  }, [path])

  useEffect(() => {
    current.current = path
    let stopped = false
    let timer
    const tick = async () => {
      if (!document.hidden) await refresh()
      if (!stopped) timer = setTimeout(tick, interval)
    }
    tick()
    return () => {
      stopped = true
      current.current = null
      clearTimeout(timer)
    }
  }, [path, refresh, interval])

  const fresh = state.path === path
  return { data: fresh ? state.data : null, error: fresh ? state.error : null, refresh }
}
