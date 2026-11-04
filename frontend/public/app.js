/* ===========================================================================
   AutoPen front-end logic — talks to the FastAPI backend (same origin via the
   Node proxy).  Flow: start -> next-step (propose) -> approve (run via
   HexStrike, stream over WS) -> next-step ... -> report.

   Two drive modes, both honour the backend approval gate:
     • manual  — operator approves every proposed step (one /approve per step)
     • auto     — the UI auto-approves after a visible countdown; a Pause button
                  halts the loop at any moment. Uncertain steps always stop for
                  a human choice. The backend still gates every execution.
   =========================================================================== */
const $ = (id) => document.getElementById(id);
const api = (path, body) =>
  fetch("/api" + path, {
    method: body ? "POST" : "GET",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  }).then((r) => r.json());

let CONFIG = null;
let mode = null;
let engagementId = null;
let ws = null;
let phases = [];
let currentPhase = null;
let owaspState = {}; // id -> status

/* ---- drive / automation state ---- */
let drive = "manual";       // "manual" | "auto"
let paused = false;
let pendingCmd = null;       // command currently proposed & awaiting a decision
let autoTimer = null;        // countdown interval handle
const AUTO_DELAY = 4;        // seconds before auto-approval

/* ---- lifecycle state ---- */
let terminated = false;      // operator hit Terminate; freeze the loop
let lastTarget = "";         // remembered for Retry
let lastMode = "";

/* ---- live-output panel (minimize / maximize) ---- */
let termMin = false, termMax = false;

/* ---- mission stats ---- */
let stats = { steps: 0, findings: 0, exploits: 0 };
let startedAt = null;
let elapsedTimer = null;

const ICONS = {
  web: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M7 6.5h.01M10 6.5h.01"/></svg>',
  network: '<svg viewBox="0 0 24 24"><circle cx="5" cy="6" r="2"/><circle cx="19" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><path d="M5 8v2a2 2 0 002 2h10a2 2 0 002-2V8M12 14v2"/></svg>',
  full: '<svg viewBox="0 0 24 24"><path d="M12 3l8 4v5c0 5-3.5 8-8 10-4.5-2-8-5-8-10V7l8-4z"/><path d="M12 8v5m0 3v.01"/></svg>',
};
const CHIP = { web: "OWASP Top 10", network: "host & service recon", full: "foothold → root" };
const BLURB = {
  web: "Crawl the app and test it against the OWASP Top 10.",
  network: "Discover hosts, scan ports, enumerate exposed services.",
  full: "End-to-end: recon → exploit → privilege escalation → root.",
};

/* ---------- boot ---------- */
async function boot() {
  CONFIG = await api("/config");
  $("scopeText").textContent = CONFIG.scope;
  if (CONFIG.simulate) $("simBadge").style.display = "inline-block";
  const wrap = $("modes");
  wrap.innerHTML = "";
  CONFIG.modes.forEach((m) => {
    const el = document.createElement("div");
    el.className = "mode";
    el.innerHTML =
      `<div class="ic">${ICONS[m.id] || ""}</div>` +
      `<h3>${m.label.replace(/\b\w/g, (c) => c.toUpperCase())}</h3>` +
      `<p>${BLURB[m.id] || ""}</p><span class="chip">${CHIP[m.id] || ""}</span>`;
    el.onclick = () => selectMode(m.id);
    wrap.appendChild(el);
  });
}

function selectMode(m) {
  mode = m;
  phases = CONFIG.modes.find((x) => x.id === m).phases;
  $("picker").style.display = "none";
  $("console").style.display = "block";
  $("backBtn").style.display = "inline-block";
  $("modeBadge").style.display = "inline-block";
  const label = CONFIG.modes.find((x) => x.id === m).label;
  $("modeBadge").textContent = label;
  $("modePill").textContent = label;
  $("owaspCard").style.display = m === "web" ? "block" : "none";
  if (m === "web") initOwasp();
  renderPhases();
}

$("backBtn").onclick = () => resetEngagement(true);

function resetEngagement(toPicker) {
  if (ws) { ws.close(); ws = null; }
  stopAutoTimer();
  stopElapsed();
  engagementId = null; currentPhase = null; pendingCmd = null;
  terminated = false;
  paused = false; updatePauseBtn();
  $("pauseBtn").style.display = "none";
  $("terminateBtn").style.display = "none";
  $("retryBtn").style.display = "none";
  stats = { steps: 0, findings: 0, exploits: 0 }; renderStats();
  $("term").textContent = "$ awaiting target…";
  $("reportCard").style.display = "none";
  setAI("empty", `<div class="tag">idle</div><div>Enter an in-scope target and press Run.</div>`);
  if (toPicker) {
    $("console").style.display = "none";
    $("picker").style.display = "block";
    $("backBtn").style.display = "none";
    $("modeBadge").style.display = "none";
    document.querySelectorAll(".shell").forEach((s) => s.remove());
  }
}

/* ---------- terminate / retry ---------- */
async function terminateEngagement() {
  if (!engagementId || terminated) return;
  terminated = true;
  stopAutoTimer();
  stopElapsed();
  if (ws) { ws.close(); ws = null; }
  $("pauseBtn").style.display = "none";
  $("terminateBtn").style.display = "none";
  try { await api("/engagement/terminate", { engagement_id: engagementId }); } catch (e) {}
  print("// engagement terminated by operator");
  toast("danger", "Engagement terminated", "You can Retry to run it again.");
  setAI("error",
    `<div class="tag">terminated</div><div>The operator stopped this engagement.</div>
     <div class="actions"><button class="act main" id="bRetryInline">Retry</button></div>`);
  const b = $("bRetryInline"); if (b) b.onclick = () => retryEngagement();
}

async function retryEngagement() {
  const target = lastTarget || $("target").value.trim();
  const useMode = lastMode || mode;
  if (!target || !useMode) return;
  if (engagementId && !terminated) await terminateEngagement();
  resetEngagement(false);
  mode = useMode;
  $("target").value = target;
  toast("info", "Retrying engagement", target);
  await startEngagement(target);
}

$("terminateBtn").onclick = () => terminateEngagement();
$("retryBtn").onclick = () => retryEngagement();

/* ---------- drive mode switch ---------- */
$("segManual").onclick = () => setDrive("manual");
$("segAuto").onclick = () => setDrive("auto");

function setDrive(d) {
  drive = d;
  $("segManual").classList.toggle("active", d === "manual");
  $("segAuto").classList.toggle("active", d === "auto");
  $("driveNote").textContent = d === "auto"
    ? "AutoPen approves each step automatically — hit Pause to take over."
    : "You approve every step before it runs.";
  // show Pause only while an engagement is live in auto mode
  $("pauseBtn").style.display = (d === "auto" && engagementId) ? "inline-flex" : "none";
  // if switching to auto while a step is waiting, start the countdown now
  if (d === "auto" && pendingCmd && !paused) stSuccess(pendingCmd, lastReason, true);
  // if switching to manual, cancel any running countdown and show buttons
  if (d === "manual" && pendingCmd) { stopAutoTimer(); stSuccess(pendingCmd, lastReason); }
}

/* ---------- pause / resume ---------- */
$("pauseBtn").onclick = () => {
  paused = !paused;
  updatePauseBtn();
  if (paused) {
    stopAutoTimer();
    toast("warn", "Automation paused", "You now approve steps manually.");
    if (pendingCmd) stSuccess(pendingCmd, lastReason);     // reveal manual buttons
  } else {
    toast("ok", "Automation resumed", "AutoPen will drive the next steps.");
    if (pendingCmd) stSuccess(pendingCmd, lastReason, true); // restart countdown
  }
};
function updatePauseBtn() {
  const b = $("pauseBtn");
  b.classList.toggle("resumed", paused);
  $("pauseLabel").textContent = paused ? "Resume" : "Pause";
  $("pauseIcon").innerHTML = paused
    ? '<path d="M7 5l12 7-12 7z"/>'
    : '<rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/>';
}

/* ---------- mission stats / HUD ---------- */
function renderStats() {
  $("hSteps").textContent = stats.steps;
  $("hFindings").textContent = stats.findings;
  $("hExploits").textContent = stats.exploits;
}
function bump(key, flashEl) {
  stats[key]++; renderStats();
  if (flashEl) { flashEl.classList.remove("flash"); void flashEl.offsetWidth; flashEl.classList.add("flash"); }
}
function startElapsed() {
  startedAt = Date.now();
  clearInterval(elapsedTimer);
  elapsedTimer = setInterval(() => {
    const s = Math.floor((Date.now() - startedAt) / 1000);
    $("hElapsed").textContent =
      String(Math.floor(s / 60)).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0");
  }, 1000);
}
function stopElapsed() { clearInterval(elapsedTimer); $("hElapsed").textContent = "00:00"; }

/* ---------- scope badge ---------- */
$("target").addEventListener("input", (e) => {
  const v = e.target.value.trim();
  const b = $("scope");
  if (!v) { b.className = "badge idle"; b.textContent = "no target"; }
  else { b.className = "badge idle"; b.textContent = "press Run to check"; }
});

/* ---------- phases ---------- */
function renderPhases() {
  const idx = currentPhase ? phases.indexOf(currentPhase) : -1;
  $("phases").innerHTML = phases
    .map((p, i) => {
      const cls = idx >= 0 && i < idx ? "done" : i === idx ? "active" : "";
      return `<div class="phase ${cls}"><span class="dot"></span>${p}</div>`;
    })
    .join("");
}
function isExploitPhase(p) {
  return /exploit|exploitation|privilege|root|foothold/i.test(p || "");
}

/* ---------- OWASP ---------- */
function initOwasp() {
  owaspState = {};
  CONFIG.owasp.forEach((o) => (owaspState[o.id] = "pending"));
  renderOwasp();
}
function renderOwasp() {
  const label = { pending: "pending", testing: "testing", clear: "clear", issue: "issue found" };
  $("owaspList").innerHTML = CONFIG.owasp
    .map((o) => {
      const s = owaspState[o.id] || "pending";
      return `<div class="owasp-row"><span class="id">${o.id}</span><span class="nm">${o.name}</span><span class="st ${s}">${label[s]}</span></div>`;
    })
    .join("");
}

/* ---------- AI panel states ---------- */
let lastReason = "";
function setAI(state, html) { const a = $("ai"); a.className = "ai s-" + state; a.innerHTML = html; }

function stLoading() {
  setAI("loading", `<div class="tag">thinking</div><div>Asking Claude for the next step…</div><div class="progress"><div id="bar"></div></div>`);
  let w = 0; const t = setInterval(() => { w = Math.min(w + 9, 90); const b = $("bar"); if (b) b.style.width = w + "%"; }, 260);
  return () => clearInterval(t);
}
function esc(s) { return (s || "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c])); }

/* Suggested step. In auto mode (not paused) we render a countdown and
   auto-approve; otherwise we show the manual approve/edit/reject buttons. */
function stSuccess(cmd, reason, forceAuto) {
  pendingCmd = cmd; lastReason = reason;
  const runningAuto = (drive === "auto" && !paused) || forceAuto === true;

  if (runningAuto && drive === "auto" && !paused) {
    setAI("auto",
      `<div class="tag">autonomous — next step</div>
       <div class="cmd">${esc(cmd)}</div>
       <div class="reason">why: ${esc(reason)}</div>
       <div class="autorow">
         <span class="ring" id="aRing"><span id="aNum">${AUTO_DELAY}</span></span>
         <span>auto-approving &amp; running… <b>Pause</b> to take control</span>
       </div>
       <div class="actions">
         <button class="act main" id="bNow">Run now</button>
         <button class="act" id="bEdit">Edit</button>
         <button class="act danger" id="bReject">Reject</button>
       </div>`);
    $("bNow").onclick = () => { stopAutoTimer(); approve(cmd); };
    $("bEdit").onclick = () => { stopAutoTimer(); editStep(cmd); };
    $("bReject").onclick = () => { stopAutoTimer(); reject(); };
    startAutoTimer(cmd);
    return;
  }

  // manual (or paused auto)
  setAI("success",
    `<div class="tag">suggested step</div>
     <div class="cmd">${esc(cmd)}</div>
     <div class="reason">why: ${esc(reason)}</div>
     <div class="actions">
       <button class="act main" id="bApprove">Approve &amp; run</button>
       <button class="act" id="bEdit">Edit</button>
       <button class="act danger" id="bReject">Reject</button>
       <button class="act" id="bRegen">Regenerate</button>
     </div>`);
  $("bApprove").onclick = () => approve(cmd);
  $("bEdit").onclick = () => editStep(cmd);
  $("bReject").onclick = () => reject();
  $("bRegen").onclick = () => nextStep();
}

function startAutoTimer(cmd) {
  stopAutoTimer();
  let left = AUTO_DELAY;
  const tick = () => {
    const ring = $("aRing"), num = $("aNum");
    if (!ring) { stopAutoTimer(); return; }
    const pct = ((AUTO_DELAY - left) / AUTO_DELAY) * 100;
    ring.style.setProperty("--p", pct + "%");
    if (num) num.textContent = left;
    if (left <= 0) { stopAutoTimer(); approve(cmd); return; }
    left--;
  };
  tick();
  autoTimer = setInterval(tick, 1000);
}
function stopAutoTimer() { if (autoTimer) { clearInterval(autoTimer); autoTimer = null; } }

function stUncertain(reason, options) {
  stopAutoTimer(); pendingCmd = null;
  if (drive === "auto") toast("warn", "Needs your decision", "AutoPen is unsure — pick a path to continue.");
  setAI("uncertain",
    `<div class="tag">uncertain — verify first</div>
     <div class="reason">${esc(reason)}</div>
     <div>More than one plausible path. Choose one:</div>
     ${options.map((o, i) => `<div class="alt" data-i="${i}">${esc(o)}</div>`).join("")}
     <div class="actions"><button class="act" id="bRegen">Regenerate</button></div>`);
  document.querySelectorAll(".alt").forEach((el) =>
    (el.onclick = () => nextStep({ choice: options[+el.dataset.i] })));
  $("bRegen").onclick = () => nextStep();
}
function stError(msg) {
  stopAutoTimer(); pendingCmd = null;
  setAI("error",
    `<div class="tag">error</div><div>${esc(msg)}</div>
     <div class="actions">
       <button class="act main" id="bRetry">Retry</button>
       <button class="act" id="bManual">Continue manually</button>
     </div>`);
  $("bRetry").onclick = () => nextStep();
  $("bManual").onclick = () => manual();
}

/* ---------- terminal ---------- */
function stripAnsi(s) {
  // drop ANSI colour escapes and visible ␛ markers for readability
  return (s || "")
    .replace(/\x1b\[[0-9;]*[A-Za-z]/g, "")
    .replace(/␛\[[0-9;]*[A-Za-z]/g, "")
    .replace(/␛/g, "");
}
function print(line) {
  const t = $("term");
  t.textContent += "\n" + stripAnsi(line);
  t.scrollTop = t.scrollHeight;
}

/* ---------- live-output panel: minimize / maximize ---------- */
$("termMinBtn").onclick = () => {
  termMin = !termMin;
  $("termCard").classList.toggle("term-minimized", termMin);
  $("termMinBtn").textContent = termMin ? "+" : "–";
  if (termMin && termMax) {
    termMax = false;
    $("termCard").classList.remove("term-maximized");
    document.body.classList.remove("has-term-overlay");
  }
};
$("termMaxBtn").onclick = () => {
  termMax = !termMax;
  $("termCard").classList.toggle("term-maximized", termMax);
  document.body.classList.toggle("has-term-overlay", termMax);
  $("termMaxBtn").textContent = termMax ? "⤡" : "⤢";
  if (termMax && termMin) {
    termMin = false;
    $("termCard").classList.remove("term-minimized");
    $("termMinBtn").textContent = "–";
  }
  if (termMax) { const t = $("term"); t.scrollTop = t.scrollHeight; }
};

/* ---------- exploit detection + shell windows ---------- */
const WIN_SIGNALS = [
  /meterpreter session \d+ opened/i,
  /command shell session \d+ opened/i,
  /backdoor has been spawned/i,
  /session \d+ (created|opened)/i,
  /uid=\d+\([^)]*\)\s+gid=\d+/i,
  /\broot@[\w.-]+:/i,
  /VULNERABLE \(Exploitable\)/i,
  /shell session .*opened/i,
];
function detectExploit(command, output) {
  if (!isExploitPhase(currentPhase)) return;
  const text = stripAnsi(output || "");
  if (WIN_SIGNALS.some((re) => re.test(text))) {
    const confirmed = /VULNERABLE \(Exploitable\)/i.test(text) &&
      !/uid=|session \d+|root@|backdoor/i.test(text);
    if (confirmed) {
      // vuln confirmed but no interactive foothold yet → finding, not a shell
      bump("findings", $("hFindings").closest(".stat"));
      toast("warn", "Vulnerability confirmed", shortTarget());
    } else {
      const isRoot = /uid=0\(root\)/i.test(text) || /root@[\w.-]+:/i.test(text);
      bump("exploits", $("hExploits").closest(".stat"));
      toast("exploit", isRoot ? "⚡ Root shell landed" : "⚡ Exploit landed",
        (isRoot ? "Root session" : "Session") + " spawned on " + shortTarget());
      spawnShell(command, text, isRoot);
    }
  }
}
function shortTarget() {
  const t = (engagementId && $("hTarget").textContent) || $("target").value || "target";
  return t;
}

let shellCount = 0, zTop = 910;
function spawnShell(command, output, isRoot) {
  shellCount++;
  const id = "sh" + shellCount;
  const host = (shortTarget() || "target").replace(/^https?:\/\//, "").split("/")[0];
  const user = isRoot ? "root" : "www-data";
  const prompt = isRoot ? `root@${host}:~#` : `www-data@${host}:/var/www/html$`;
  const dock = $("shellDock");
  const el = document.createElement("div");
  el.className = "shell" + (isRoot ? " rootshell" : "");
  el.id = id;
  el.tabIndex = 0;
  el.style.zIndex = ++zTop;
  const offset = (shellCount - 1) % 4;
  el.style.left = `calc(50% - 280px + ${offset * 26}px)`;
  el.style.top = `${90 + offset * 26}px`;
  el.innerHTML =
    `<div class="bar" data-drag>
       <div class="lights"><i class="r"></i><i class="y"></i><i class="g"></i></div>
       <div class="ttl">${esc(user)} session @ ${esc(host)}</div>
       <button class="wbtn" data-min title="minimize">–</button>
       <button class="wbtn" data-close title="close">×</button>
     </div>
     <div class="body"><span class="cmd">${esc(prompt)}</span> <span class="mut">${esc(command)}</span>\n<span class="bodytext"></span></div>
     <div class="hint">click inside, then type a command (whoami, id, ls, cat root.txt, exit…) — simulated shell</div>`;
  dock.appendChild(el);

  el.onmousedown = () => (el.style.zIndex = ++zTop);
  el.querySelector("[data-close]").onclick = () => el.remove();
  el.querySelector("[data-min]").onclick = () => el.classList.toggle("min");
  makeDraggable(el, el.querySelector("[data-drag]"));
  el.addEventListener("mousedown", (e) => { if (!e.target.closest(".wbtn")) el.focus(); });

  // "type" the captured proof so you can watch the session come alive
  const bodyText = el.querySelector(".bodytext");
  const bodyEl = el.querySelector(".body");
  const lines = output.split("\n").filter((l) => l.trim()).slice(-18);
  let i = 0;
  (function typeLine() {
    if (!el.isConnected || i >= lines.length) {
      if (el.isConnected) armInteractiveShell(el, bodyEl, prompt, { root: isRoot, host });
      return;
    }
    const span = document.createElement("span");
    span.className = /vulnerable|open|success|session|uid=|root@|spawned|\+/i.test(lines[i]) ? "ok" : "";
    span.textContent = lines[i] + "\n";
    bodyText.appendChild(span);
    bodyEl.scrollTop = bodyEl.scrollHeight;
    i++;
    setTimeout(typeLine, 70);
  })();

  el.focus();
}

/* Wires real keyboard input into a spawned shell window — this is the fix for
   "keyboard input doesn't work after getting root access": the window now has
   a focusable, listening prompt line with a small simulated command table. */
function armInteractiveShell(el, bodyEl, prompt, ctx) {
  let buf = "";
  const newLine = () => {
    const line = document.createElement("div");
    line.className = "shline";
    line.innerHTML = `<span class="cmd">${esc(prompt)}</span> <span class="typed"></span><span class="cur"></span>`;
    bodyEl.appendChild(line);
    bodyEl.scrollTop = bodyEl.scrollHeight;
    return line;
  };
  let line = newLine();

  el.addEventListener("keydown", (e) => {
    if (!el.isConnected || el.classList.contains("min")) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const typedSpan = line.querySelector(".typed");
    if (e.key === "Enter") {
      e.preventDefault();
      const cmdline = buf; buf = "";
      const reply = mockShellReply(cmdline, ctx);
      if (reply === "__CLEAR__") {
        bodyEl.querySelectorAll(".shline").forEach((n) => n.remove());
        line = newLine();
        return;
      }
      if (reply === "__EXIT__") {
        const closing = document.createElement("div");
        closing.className = "shline mut";
        closing.textContent = "logout";
        bodyEl.appendChild(closing);
        setTimeout(() => el.remove(), 450);
        return;
      }
      if (reply) {
        const out = document.createElement("div");
        out.className = "shline out";
        out.textContent = reply;
        bodyEl.appendChild(out);
      }
      line = newLine();
      bodyEl.scrollTop = bodyEl.scrollHeight;
      return;
    }
    if (e.key === "Backspace") {
      e.preventDefault();
      buf = buf.slice(0, -1);
      typedSpan.textContent = buf;
      return;
    }
    if (e.key.length === 1) {
      e.preventDefault();
      buf += e.key;
      typedSpan.textContent = buf;
    }
  });
}

/* A tiny canned command table — fully client-side, nothing here ever reaches
   a real shell. Reflects the privilege level the exploit output reported. */
function mockShellReply(cmdline, ctx) {
  const c = cmdline.trim();
  if (c === "") return "";
  const host = ctx.host;
  if (c === "whoami") return ctx.root ? "root" : "www-data";
  if (c === "id") return ctx.root
    ? "uid=0(root) gid=0(root) groups=0(root)"
    : "uid=33(www-data) gid=33(www-data) groups=33(www-data)";
  if (c === "hostname") return host;
  if (c === "pwd") return ctx.root ? "/root" : "/var/www/html";
  if (c === "uname -a") return `Linux ${host} 4.4.0-142-generic #168-Ubuntu SMP x86_64 GNU/Linux`;
  if (c === "ls" || c === "ls -la" || c === "ls -l") return ctx.root
    ? "total 24\ndrwx------  4 root root 4096 .\n-rw-------  1 root root   33 root.txt\n-rwx------  1 root root  120 cleanup.sh"
    : "total 16\ndrwxr-xr-x 3 www-data www-data 4096 .\nindex.php\nconfig.php\nuploads/";
  if (/^cat\s+(\/root\/)?root\.txt$/.test(c)) return ctx.root
    ? "b2e1c9a7f4de4e6c9d0a5f6b7c8d9e0f   (simulated flag — demo only)"
    : "cat: root.txt: Permission denied";
  if (c === "clear") return "__CLEAR__";
  if (c === "exit" || c === "logout") return "__EXIT__";
  if (c === "help") return "(simulated shell) try: whoami, id, hostname, pwd, uname -a, ls, cat root.txt, clear, exit";
  return `bash: ${c.split(" ")[0]}: command not found`;
}

function makeDraggable(el, handle) {
  let sx, sy, ox, oy, on = false;
  handle.addEventListener("mousedown", (e) => {
    if (e.target.closest(".wbtn")) return;
    on = true; sx = e.clientX; sy = e.clientY;
    const r = el.getBoundingClientRect(); ox = r.left; oy = r.top;
    el.style.left = ox + "px"; el.style.top = oy + "px";
    e.preventDefault();
  });
  window.addEventListener("mousemove", (e) => {
    if (!on) return;
    el.style.left = ox + (e.clientX - sx) + "px";
    el.style.top = Math.max(4, oy + (e.clientY - sy)) + "px";
  });
  window.addEventListener("mouseup", () => (on = false));
}

/* ---------- toasts ---------- */
function toast(kind, title, sub) {
  const ICON = { ok: "✓", warn: "⚠", danger: "✕", exploit: "⚡", info: "ℹ" };
  const el = document.createElement("div");
  el.className = "toast " + kind;
  el.innerHTML = `<span class="ic">${ICON[kind] || "ℹ"}</span>
    <span class="tx"><b>${esc(title)}</b>${sub ? `<span>${esc(sub)}</span>` : ""}</span>`;
  $("toasts").appendChild(el);
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 320); }, 4200);
}

/* ---------- WebSocket ---------- */
function openWs(id) {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  ws = new WebSocket(`${proto}://${location.host}/ws/${id}`);
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.type === "status" && m.state === "running") {
      lastRunCommand = m.command;
      print(`$ [${m.phase}] running: ${m.command}`);
    } else if (m.type === "output") {
      print(m.text);
      detectExploit(lastRunCommand, m.text);
    } else if (m.type === "done") {
      print("  …step complete.");
      bump("steps");
      if (!terminated) nextStep(); // feed the new output back to Claude
    } else if (m.type === "status" && m.state === "terminated") {
      terminated = true;
    }
  };
  ws.onclose = () => { ws = null; };
}
let lastRunCommand = "";

/* ---------- engagement control ---------- */
$("runBtn").onclick = async () => {
  const target = $("target").value.trim();
  if (!target) { toast("danger", "No target", "Enter an in-scope target first."); return; }
  await startEngagement(target);
};

async function startEngagement(target) {
  terminated = false;
  lastTarget = target; lastMode = mode;
  $("runBtn").disabled = true;
  $("term").textContent = `$ starting ${mode} engagement against ${target}`;
  $("reportCard").style.display = "none";
  if (mode === "web") initOwasp();
  const res = await api("/engagement/start", { mode, target });
  $("runBtn").disabled = false;
  if (!res.ok) {
    $("scope").className = "badge danger";
    $("scope").textContent = res.out_of_scope ? "out of scope" : "error";
    toast("danger", res.out_of_scope ? "Out of scope" : "Could not start", res.error);
    stError(res.error);
    return;
  }
  $("scope").className = "badge ok";
  $("scope").textContent = "in scope";
  engagementId = res.engagement_id;
  phases = res.phases;
  // reset run state
  stats = { steps: 0, findings: 0, exploits: 0 }; renderStats();
  paused = false; updatePauseBtn();
  $("hTarget").textContent = target;
  $("pauseBtn").style.display = drive === "auto" ? "inline-flex" : "none";
  $("terminateBtn").style.display = "inline-flex";
  $("retryBtn").style.display = "inline-flex";
  startElapsed();
  toast(drive === "auto" ? "info" : "ok",
    drive === "auto" ? "Autonomous run started" : "Engagement started",
    drive === "auto" ? "Pause anytime to take control." : "Approve each step to proceed.");
  openWs(engagementId);
  nextStep();
}

async function nextStep(extra = {}) {
  if (!engagementId || terminated) return;
  const stop = stLoading();
  let res;
  try {
    res = await api("/next-step", { engagement_id: engagementId, ...extra });
  } catch (e) { stop(); stError("Could not reach the backend."); return; }
  stop();
  if (!res.ok) { stError(res.error || "unknown error"); return; }

  currentPhase = res.phase; renderPhases();
  if (mode === "web" && res.owasp_update) {
    Object.assign(owaspState, res.owasp_update); renderOwasp();
    // count freshly found OWASP issues
    Object.values(res.owasp_update).forEach((v) => {
      if (v === "issue") { bump("findings", $("hFindings").closest(".stat")); toast("warn", "OWASP issue found", res.phase); }
    });
  }

  if (res.state === "complete" || res.engagement_complete) { finish(); return; }
  if (res.state === "uncertain") { stUncertain(res.reason, res.options || []); return; }
  if (res.state === "error") { stError(res.reason || "model error"); return; }
  if (!res.command) { stError("No command returned. Try Regenerate."); return; }
  stSuccess(res.command, res.reason);
}

async function approve(cmd) {
  if (terminated) return;
  stopAutoTimer(); pendingCmd = null;
  setAI("loading", `<div class="tag">running</div><div>Executing via HexStrike…</div><div class="progress"><div style="width:40%"></div></div>`);
  const res = await api("/approve", { engagement_id: engagementId, command: cmd });
  if (!res.ok) stError(res.error || "could not start command");
  // output + next step arrive over the WebSocket ("done" triggers nextStep)
}
function editStep(cmd) {
  const v = prompt("Edit the command before it runs:", cmd);
  if (v && v.trim()) approve(v.trim());
  else if (pendingCmd) stSuccess(pendingCmd, lastReason); // cancelled → restore
}
async function reject() {
  stopAutoTimer(); pendingCmd = null;
  await api("/reject", { engagement_id: engagementId });
  print("// step rejected by operator");
  toast("info", "Step rejected", "Asking Claude for a different approach.");
  nextStep({ feedback: "The operator rejected the previous suggestion. Propose a different step." });
}
function manual() {
  const v = prompt("Enter a command to run manually:", "");
  if (v && v.trim()) approve(v.trim());
}

async function finish() {
  stopAutoTimer(); pendingCmd = null; stopElapsed();
  $("pauseBtn").style.display = "none";
  $("terminateBtn").style.display = "none";
  currentPhase = phases[phases.length - 1]; renderPhases();
  setAI("complete", `<div class="tag">complete</div><div>Engagement finished. Generating report…</div>`);
  toast("ok", "Engagement complete", "Building the AI report…");
  const res = await api("/report", { engagement_id: engagementId });
  $("reportCard").style.display = "block";
  if (res.ok) {
    $("report").innerHTML = mdToHtml(res.markdown);
    $("report").dataset.md = res.markdown;
  } else {
    $("report").textContent = "Report error: " + (res.error || "unknown");
  }
}

$("copyReport").onclick = () => {
  const md = $("report").dataset.md || $("report").textContent;
  navigator.clipboard?.writeText(md);
  $("copyReport").textContent = "copied ✓";
  setTimeout(() => ($("copyReport").textContent = "Copy markdown"), 1500);
};

/* ---------- tiny markdown renderer (headings, bold, code, lists) ---------- */
function mdToHtml(md) {
  const lines = (md || "").split("\n");
  let html = "", inList = false;
  const inline = (s) =>
    esc(s)
      .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
      .replace(/`([^`]+)`/g, "<code>$1</code>");
  for (let raw of lines) {
    const l = raw.replace(/\r$/, "");
    if (/^#\s+/.test(l)) { if (inList) { html += "</ul>"; inList = false; } html += `<h1>${inline(l.replace(/^#\s+/, ""))}</h1>`; }
    else if (/^##\s+/.test(l)) { if (inList) { html += "</ul>"; inList = false; } html += `<h2>${inline(l.replace(/^##\s+/, ""))}</h2>`; }
    else if (/^###\s+/.test(l)) { if (inList) { html += "</ul>"; inList = false; } html += `<h2>${inline(l.replace(/^###\s+/, ""))}</h2>`; }
    else if (/^[-*]\s+/.test(l)) { if (!inList) { html += "<ul>"; inList = true; } html += `<li>${inline(l.replace(/^[-*]\s+/, ""))}</li>`; }
    else if (l.trim() === "") { if (inList) { html += "</ul>"; inList = false; } }
    else { if (inList) { html += "</ul>"; inList = false; } html += `<p>${inline(l)}</p>`; }
  }
  if (inList) html += "</ul>";
  return html;
}

boot();
