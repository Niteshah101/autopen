import { ChevronDown, ChevronUp } from 'lucide-react'
import { useEffect, useState } from 'react'

/**
 * A list that shows only the first `limit` items until the reader expands it, so long history
 * does not run off the bottom of the page. `render` returns one <li> per item (with a key).
 * Pass `reset` (e.g. a scope id or tab name) to collapse again when the context changes.
 */
export default function MoreList({ items = [], render, limit = 6, className = 'rows', noun = 'item', reset }) {
  const [expanded, setExpanded] = useState(false)
  useEffect(() => { setExpanded(false) }, [reset])

  const extra = items.length - limit
  const shown = expanded ? items : items.slice(0, limit)
  return (
    <>
      <ul className={className}>{shown.map(render)}</ul>
      {extra > 0 && (
        <button type="button" className="more-toggle" aria-expanded={expanded} onClick={() => setExpanded((v) => !v)}>
          {expanded
            ? <><ChevronUp /> Show less</>
            : <><ChevronDown /> Show {extra} more {noun}{extra === 1 ? '' : 's'}</>}
        </button>
      )}
    </>
  )
}
