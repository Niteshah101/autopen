/** Small, dependency-free visual primitives: stat tiles, ring gauges, sparklines, a donut and
 *  skeleton loaders. All plain SVG/CSS so they stay offline and match the AutoPen theme. */

export function StatTile({ label, value, hint, tone = 'teal', icon: Icon, to, onClick }) {
  const inner = (
    <>
      <span className="stat-top">{Icon && <Icon />} {label}</span>
      <b>{value}</b>
      {hint && <span className="stat-hint">{hint}</span>}
    </>
  )
  const className = `stat-tile ${tone}`
  if (to || onClick) return <a className={className} href={to} onClick={onClick}>{inner}</a>
  return <div className={className}>{inner}</div>
}

export function Sparkline({ points = [], tone = 'teal', max }) {
  const width = 100
  const height = 30
  if (points.length < 2) {
    return <svg className={`spark ${tone}`} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden="true" />
  }
  const top = max ?? Math.max(1, ...points)
  const n = points.length
  const xy = points.map((v, i) => [
    (i / (n - 1)) * width,
    height - (Math.max(0, Math.min(v, top)) / top) * (height - 2) - 1,
  ])
  const line = xy.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join(' ')
  const area = `${line} L${width} ${height} L0 ${height} Z`
  return (
    <svg className={`spark ${tone}`} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden="true">
      <path className="spark-area" d={area} />
      <path className="spark-line" d={line} />
    </svg>
  )
}

export function Gauge({ label, value, tone = 'teal', spark }) {
  const known = value != null
  const pct = Math.max(0, Math.min(100, Math.round(value ?? 0)))
  const R = 34
  const C = 2 * Math.PI * R
  return (
    <div className={`gauge ${tone}`} role="img" aria-label={`${label}: ${known ? `${pct}%` : 'no reading'}`}>
      <div className="gauge-ring">
        <svg viewBox="0 0 80 80" width="88" height="88" aria-hidden="true">
          <circle className="gauge-track" cx="40" cy="40" r={R} />
          <circle className="gauge-fill" cx="40" cy="40" r={R} transform="rotate(-90 40 40)"
            style={{ strokeDasharray: C, strokeDashoffset: C * (1 - pct / 100) }} />
        </svg>
        <div className="gauge-center"><strong>{known ? pct : '–'}</strong><span>{known ? '%' : ''}</span></div>
      </div>
      <span className="gauge-label meta">{label}</span>
      {spark && spark.length > 1 && <Sparkline points={spark} tone={tone} max={100} />}
    </div>
  )
}

export function Donut({ segments = [], size = 104, label }) {
  const total = segments.reduce((sum, s) => sum + s.value, 0)
  const R = 34
  const C = 2 * Math.PI * R
  let offset = 0
  return (
    <div className="donut" style={{ width: size, height: size }}>
      <svg viewBox="0 0 80 80" width={size} height={size} aria-hidden="true">
        <circle className="donut-track" cx="40" cy="40" r={R} />
        {total > 0 && segments.filter((s) => s.value > 0).map((s) => {
          const frac = s.value / total
          const dash = <circle key={s.className} className={`donut-seg ${s.className}`} cx="40" cy="40" r={R}
            transform="rotate(-90 40 40)"
            style={{ strokeDasharray: `${(C * frac).toFixed(2)} ${C.toFixed(2)}`, strokeDashoffset: (-C * offset).toFixed(2) }} />
          offset += frac
          return dash
        })}
      </svg>
      <div className="donut-center"><strong>{total}</strong>{label && <span className="meta">{label}</span>}</div>
    </div>
  )
}

export function Skeleton({ lines = 3 }) {
  return (
    <div className="skeleton" aria-hidden="true">
      {Array.from({ length: lines }).map((_, i) => (
        <span key={i} className="sk-line" style={{ width: `${65 + ((i * 37) % 30)}%` }} />
      ))}
    </div>
  )
}
