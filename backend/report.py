"""The HTML report of a network scan: one file without scripts or outside resources, so it
can be opened, printed or sent anywhere. Everything from the scan is escaped."""
import time
from html import escape

LABELS = {
    "critical": ("Critical", "Fix now"),
    "high": ("High", "Fix soon"),
    "medium": ("Medium", "Plan a fix"),
    "low": ("Low", "Fix when convenient"),
    "info": ("Info", "Good to know"),
}
# Severity is never shown by color alone: every mark has its name or number next to it.
CSS = """
:root { --bg:#090d11; --panel:#0f151a; --line:#26333d; --text:#d9e2e8; --dim:#9aabb7; --teal:#2dd4bf; --code:#090d11;
  --critical:#dc3c3d; --high:#f18a59; --medium:#fbb315; --low:#4c9be8; --info:#7d8f9c; color-scheme:dark; }
* { box-sizing:border-box; margin:0; }
body { background:var(--bg); color:var(--text); font:16px/1.6 system-ui,sans-serif; }
main { max-width:980px; margin:0 auto; padding:36px 22px 60px; display:grid; gap:34px; grid-template-columns:minmax(0,1fr); }
h1 { font-size:30px; line-height:1.2; overflow-wrap:anywhere; } h2 { font-size:21px; margin-bottom:12px; } h3 { font-size:17px; overflow-wrap:anywhere; }
h4 { margin:14px 0 4px; font-size:15px; }
p { max-width:75ch; overflow-wrap:anywhere; } .dim { color:var(--dim); font-size:14px; } a { color:var(--teal); }
.risk { display:flex; flex-wrap:wrap; gap:16px 30px; align-items:center; padding:22px; border:1px solid var(--line); border-left:8px solid var(--c); border-radius:8px; background:var(--panel); }
.risk strong { display:block; font-size:34px; line-height:1.2; } .risk p { flex:1 1 380px; }
.tiles { display:grid; grid-template-columns:repeat(5,minmax(0,1fr)); gap:10px; }
.tile { padding:12px 14px; border:1px solid var(--line); border-top:5px solid var(--c); border-radius:8px; background:var(--panel); }
.tile b { display:block; font-size:32px; line-height:1.2; }
.bars { display:grid; gap:20px; margin-top:22px; } .bar { display:flex; gap:2px; height:28px; margin:6px 0; }
.bar i { min-width:4px; border-radius:4px; background:var(--c); color:#0b0b0b; font:600 13px/28px system-ui,sans-serif; padding-left:7px; overflow:hidden; }
.bar .critical { color:#fff; }
.legend { display:flex; flex-wrap:wrap; gap:4px 18px; color:var(--dim); font-size:14px; } .legend span::before { content:''; display:inline-block; width:10px; height:10px; margin-right:6px; border-radius:2px; background:var(--c); }
.scroll { overflow-x:auto; } table { width:100%; border-collapse:collapse; font-size:15px; } th,td { padding:8px 14px 8px 0; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; } th { color:var(--dim); font-weight:400; } td { overflow-wrap:anywhere; }
.badge { display:inline-block; padding:1px 10px; border:1px solid var(--c); border-left-width:8px; border-radius:4px; font-size:14px; white-space:nowrap; }
.finding { padding:18px 20px; border:1px solid var(--line); border-left:6px solid var(--c); border-radius:8px; background:var(--panel); break-inside:avoid-page; }
.finding + .finding { margin-top:14px; } .finding header { display:flex; flex-wrap:wrap; gap:6px 14px; align-items:center; margin-bottom:8px; }
ol,ul { padding-left:22px; } li { overflow-wrap:anywhere; } li + li { margin-top:4px; }
.score { display:inline-block; width:90px; height:8px; margin-left:8px; border-radius:4px; background:var(--line); overflow:hidden; } .score i { display:block; height:100%; background:var(--c); }
details { margin-top:10px; } summary { cursor:pointer; color:var(--dim); } pre { margin-top:8px; padding:12px; border-radius:6px; background:var(--code); white-space:pre-wrap; overflow-wrap:anywhere; font-size:13px; }
.critical { --c:var(--critical); } .high { --c:var(--high); } .medium { --c:var(--medium); } .low { --c:var(--low); } .info { --c:var(--info); }
@media (max-width:640px) { .tiles { grid-template-columns:repeat(2,minmax(0,1fr)); } }
@media print { :root { --bg:#fff; --panel:#fff; --line:#ccd4da; --text:#111; --dim:#4c5963; --teal:#00695c; --code:#f3f5f7; color-scheme:light; } * { print-color-adjust:exact; -webkit-print-color-adjust:exact; } main { padding:0; } }
"""


def severity_of(cvss: float) -> str:
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low" if cvss > 0 else "info"


def _level(cvss: float | None) -> str:
    return severity_of(cvss or 0)


def _bar(title: str, counts: dict) -> str:
    total = sum(counts.values())
    if not total:
        return ""
    shown = [(level, n) for level, n in counts.items() if n]
    label = ", ".join(f"{LABELS[level][0]} {n}" for level, n in shown)
    blocks = "".join(
        f'<i class="{level}" style="flex:{n} 1 0" title="{LABELS[level][0]}: {n} of {total}">{n if n / total > 0.05 else ""}</i>'
        for level, n in shown)
    legend = "".join(f'<span class="{level}">{LABELS[level][0]} ({n})</span>' for level, n in shown)
    return (f'<div><h3>{title}</h3><div class="bar" role="img" aria-label="{title}: {label}">{blocks}</div>'
            f'<div class="legend">{legend}</div></div>')


def _cve_table(cves: list[dict]) -> str:
    rows = []
    for cve in cves:
        level = _level(cve["cvss"])
        score = "Not given" if cve["cvss"] is None else (
            f'{cve["cvss"]:.1f} <span class="score {level}"><i style="width:{cve["cvss"] * 10:.0f}%"></i></span>')
        name = escape(cve["id"])
        rows.append(f'<tr><td><a href="https://nvd.nist.gov/vuln/detail/{name}" target="_blank" rel="noreferrer noopener">{name}</a></td>'
                    f'<td>{escape(cve["software"])}</td><td>{score}</td><td>{"" if cve["cvss"] is None else LABELS[level][0]}</td></tr>')
    return ('<div class="scroll"><table><tr><th>CVE</th><th>Applies to</th><th>Score (0 to 10)</th><th>Severity</th></tr>'
            f'{"".join(rows)}</table></div>')


def _where(finding: dict) -> str:
    return escape(finding["host"]) + (f", port {finding['port']}" if finding["port"] else "")


def _finding(finding: dict) -> str:
    level = finding["severity"]
    parts = [
        f'<article class="finding {level}"><header><span class="badge">{LABELS[level][0]}</span><h3>{escape(finding["title"])}</h3></header>',
        f'<p class="dim">{_where(finding)} · {escape(finding["name"])}</p>',
    ]
    if finding["meaning"]:
        parts.append(f'<h4>What this means</h4><p>{escape(finding["meaning"])}</p>')
    parts.append("<h4>How to fix it</h4><ol>" + "".join(f"<li>{escape(s)}</li>" for s in finding["fix"]) + "</ol>")
    if finding.get("judged"):
        parts.append('<p class="dim">No CVE score exists for this finding. The severity is Claude\'s judgment.</p>')
    cves = finding["cves"]
    if cves:
        state = ("A test reported a weakness here; see the test results below." if finding["confirmed"]
                 else "Possible: matched by version number, not tested.")
        parts.append(f'<h4>Known weaknesses (CVE): {len(cves)}</h4><p class="dim">{state}</p>{_cve_table(cves[:8])}')
        if len(cves) > 8:
            parts.append(f"<details><summary>Show {len(cves) - 8} more</summary>{_cve_table(cves[8:])}</details>")
    if finding["checks"]:
        output = "\n\n".join(f"{c['name']}\n{c['output']}" for c in finding["checks"])
        parts.append(f"<details><summary>Test results from nmap</summary><pre>{escape(output)}</pre></details>")
    return "".join(parts) + "</article>"


def count_web(findings: list[dict]) -> dict:
    return {level: sum(f["severity"] == level for f in findings) for level in LABELS}


def _web_finding(finding: dict) -> str:
    level = finding["severity"] if finding["severity"] in LABELS else "info"
    where = escape(finding.get("location") or "The site in general")
    state = "Confirmed by a test" if finding.get("confirmed") else "Possible — needs manual confirmation"
    parts = [
        f'<article class="finding {level}"><header><span class="badge">{LABELS[level][0]}</span>'
        f'<h3>{escape(finding["title"])}</h3></header>',
        f'<p class="dim">{escape(finding.get("category") or "Web")} · {where} · {state}</p>',
    ]
    if finding.get("meaning"):
        parts.append(f'<h4>What this means</h4><p>{escape(finding["meaning"])}</p>')
    if finding.get("evidence"):
        parts.append(f'<h4>Evidence</h4><pre>{escape(finding["evidence"])}</pre>')
    if finding.get("fix"):
        parts.append("<h4>How to fix it</h4><ol>" + "".join(f"<li>{escape(s)}</li>" for s in finding["fix"]) + "</ol>")
    if finding.get("cves"):
        links = ", ".join(
            f'<a href="https://nvd.nist.gov/vuln/detail/{escape(c)}" target="_blank" rel="noreferrer noopener">{escape(c)}</a>'
            for c in finding["cves"])
        parts.append(f'<h4>Related CVEs</h4><p>{links}</p>')
    return "".join(parts) + "</article>"


def render_web(conversation: dict, doc: dict, scope_name: str) -> str:
    """Report for a Claude-driven web application test. Severities are Claude's assessment of what
    the test found; CVEs were already filtered to those present in the command output."""
    order = list(LABELS)
    findings = sorted(doc["findings"], key=lambda f: order.index(f["severity"] if f["severity"] in LABELS else "info"))
    counts = count_web(findings)
    worst = next((level for level, n in counts.items() if n), "info")
    when = time.strftime("%d %B %Y, %H:%M", time.localtime())
    target = escape(conversation.get("target", ""))
    options = conversation.get("options", {})
    from . import chat  # local import avoids a cycle at module load
    requested = [chat.WEB_CHECKS[c][0] for c in options.get("checks", []) if c in chat.WEB_CHECKS]
    if options.get("custom"):
        requested.append(f"Custom: {options['custom']}")

    tiles = "".join(
        f'<div class="tile {level}"><b>{counts[level]}</b>{name}<div class="dim">{hint}</div></div>'
        for level, (name, hint) in LABELS.items())
    asked = "".join(f"<li>{escape(r)}</li>" for r in requested) or "<li>General web application review.</li>"
    commands = "\n".join(
        i["run"]["command"] for i in conversation["items"] if i["type"] == "command" and i.get("run"))
    limits = "".join(f"<li>{escape(n)}</li>" for n in [
        "Severities here are the assistant's judgement of impact, not a scored standard like CVSS.",
        "A possible finding still needs a person to confirm it by hand before it is treated as real.",
        "Only the vulnerability classes listed above were tested; other weaknesses may still exist.",
        "The test ran the tools the assistant chose; a different approach could find more or less.",
    ])
    risk = LABELS[worst][0] if findings else "Nothing found"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Web application test of {target}</title><style>{CSS}</style></head><body><main>
<header><h1>Web application test of {target}</h1>
<p class="dim">{when} · Scope: {escape(scope_name)}</p></header>
<section class="risk {worst}"><div><span class="dim">Highest severity</span><strong>{risk}</strong></div>
<p>{escape(doc.get("overview", "")) or "See the findings below, starting with the most serious."}</p></section>
<section><h2>What was tested</h2><ul>{asked}</ul></section>
<section><h2>Findings by severity</h2><div class="tiles">{tiles}</div>
<div class="bars">{_bar("Share of findings", counts)}</div></section>
<section><h2>Findings and how to fix them</h2>{"".join(map(_web_finding, findings)) or "<p>The test found nothing to fix.</p>"}</section>
<section><h2>What this test cannot tell you</h2><ul>{limits}</ul></section>
<section><h2>Technical details</h2><details><summary>Commands that were run</summary><pre>{escape(commands)}</pre></details></section>
</main></body></html>
"""


def render(scan: dict, scope_name: str) -> str:
    findings = scan["findings"]
    counts = {level: sum(f["severity"] == level for f in findings) for level in LABELS}
    worst = next((level for level, n in counts.items() if n), "info")
    unique = {c["id"]: c for f in findings for c in f["cves"]}
    scored = [c for c in unique.values() if c["cvss"] is not None]
    cve_counts = {level: sum(_level(c["cvss"]) == level for c in scored) for level in LABELS}
    when = time.strftime("%d %B %Y, %H:%M", time.localtime(scan["started_at"]))
    target = escape(scan["target"])

    tiles = "".join(
        f'<div class="tile {level}"><b>{counts[level]}</b>{name}<div class="dim">{hint}</div></div>'
        for level, (name, hint) in LABELS.items())
    services = "".join(
        f'<tr><td>{escape(h["name"])}</td><td>{p["port"]}</td><td>{escape(p["service"] or "unknown")}</td>'
        f'<td>{escape(" ".join(filter(None, (p["product"], p["version"]))) or "not recognized")}</td><td>{len(p["cves"])}</td></tr>'
        for h in scan["hosts"] for p in h["ports"])
    commands = "\n".join(c for step in scan["steps"] for c in step["commands"])
    limits = "".join(f"<li>{escape(n)}</li>" for n in [
        *scan["notes"],
        "Only the 1,000 most used TCP ports were checked.",
        "CVEs are matched by version number. Some systems fix a weakness without changing the version, so confirm before acting.",
        "The CVE lookup needs internet access on the scanning machine. An empty list does not prove that a service is safe.",
    ])
    risk = LABELS[worst][0] if findings else "Nothing found"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Network scan of {target}</title><style>{CSS}</style></head><body><main>
<header><h1>Network scan of {target}</h1>
<p class="dim">{when} · Scope: {escape(scope_name)} · {len(scan["hosts"])} machine(s) checked</p></header>
<section class="risk {worst}"><div><span class="dim">Highest severity</span><strong>{risk}</strong></div>
<p>{escape(scan["overview"]) or "See the findings below, starting with the most serious."}</p></section>
<section><h2>Findings by severity</h2><div class="tiles">{tiles}</div>
<div class="bars">{_bar("Share of findings", counts)}{_bar(f"Known weaknesses (CVE) by score: {len(scored)}", cve_counts)}</div></section>
<section><h2>Open services</h2>{f'<div class="scroll"><table><tr><th>Machine</th><th>Port</th><th>Service</th><th>Program</th><th>CVEs</th></tr>{services}</table></div>' if services else '<p>No open ports were found.</p>'}</section>
<section><h2>Findings and how to fix them</h2>{"".join(map(_finding, findings)) or "<p>There is nothing to fix from this scan.</p>"}</section>
<section><h2>What this scan cannot tell you</h2><ul>{limits}</ul></section>
<section><h2>Technical details</h2><details><summary>Commands that were run</summary><pre>{escape(commands)}</pre></details></section>
</main></body></html>
"""
