import { createContext, useContext, useEffect, useState } from 'react'

/** Look-and-feel preferences, kept in this browser only. Applied as data-* on <html> so CSS
 *  can react (see the theme/accent/density blocks in styles.css). Backend is never involved. */
const KEY = 'autopen.prefs'
const DEFAULTS = { theme: 'dark', accent: 'teal', density: 'comfortable' }

const PrefsContext = createContext(null)
export const usePrefs = () => useContext(PrefsContext)

export function PrefsProvider({ children }) {
  const [prefs, setPrefs] = useState(() => {
    try {
      return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(KEY) || '{}') }
    } catch {
      return DEFAULTS
    }
  })

  useEffect(() => {
    const root = document.documentElement
    root.dataset.theme = prefs.theme
    root.dataset.accent = prefs.accent
    root.dataset.density = prefs.density
    localStorage.setItem(KEY, JSON.stringify(prefs))
  }, [prefs])

  const set = (patch) => setPrefs((p) => ({ ...p, ...patch }))
  const value = {
    ...prefs,
    set,
    toggleTheme: () => set({ theme: prefs.theme === 'dark' ? 'light' : 'dark' }),
    toggleDensity: () => set({ density: prefs.density === 'comfortable' ? 'compact' : 'comfortable' }),
  }
  return <PrefsContext.Provider value={value}>{children}</PrefsContext.Provider>
}
