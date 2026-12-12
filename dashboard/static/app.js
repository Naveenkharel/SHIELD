// SHIELD live dashboard client: draws the NSFNET, charts and SHAP panel
// from the server-sent events of /stream.
const ACOL = ["#64748b", "#f59e0b", "#f97316", "#ef4444", "#8b5cf6"];
const HIST = 300;                       // steps kept in the charts (30 s)
let CFG = null, view = "shield", selected = 0, lastFrame = null;
let scenario = {}, hist = [], prevActions = null, newRun = false;
const $ = (id) => document.getElementById(id);
const post = (url, body) => fetch(url, { method: "POST", headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body || {}) }).then(r => r.json());

// ------------------------------------------------------------ setup
fetch("/api/config").then(r => r.json()).then(cfg => {
  CFG = cfg;
  for (const sel of [$("entry"), $("target")])
    for (const n of cfg.nodes) sel.add(new Option(`R${n.id}`, n.id));
  $("entry").value = 11; $("target").value = 12;
  $("legend").innerHTML = cfg.actions.map((a, i) =>
    `<li><i style="background:${ACOL[i]}"></i>${a}</li>`).join("");
  buildTopology(); buildAgents(); buildTiles();
  connect();
});

function segValue(id) { return document.querySelector(`#${id} button.on`).dataset.v; }
for (const id of ["flavor", "pattern", "view"])
  $(id).addEventListener("click", e => {
    if (e.target.tagName !== "BUTTON") return;
    $(id).querySelectorAll("button").forEach(b => b.classList.toggle("on", b === e.target));
    if (id === "view") { view = e.target.dataset.v; if (lastFrame) drawFrame(lastFrame); }
  });
$("intensity").oninput = e => $("intensity-v").textContent = e.target.value;
$("duration").oninput = e => $("duration-v").textContent = e.target.value;
$("speed").onchange = e => post("/api/speed", { speed: +e.target.value });
$("launch").onclick = async () => {
  const body = { flavor: +segValue("flavor"), pattern: +segValue("pattern"),
    intensity: +$("intensity").value,
    duration: +$("duration").value, entry: +$("entry").value, target: +$("target").value,
    flash: $("withflash").checked };
  const r = await post("/api/attack", body);
  if (!r.ok) log(`⚠ ${r.error}`);
};
$("flashonly").onclick = () => post("/api/flash", { target: +$("target").value });
$("reset").onclick = () => post("/api/reset");

function selectRouter(r) {
  selected = r; $("shap-router").textContent = r;
  document.querySelectorAll(".agent").forEach((el, i) => el.classList.toggle("sel", i === r));
  post("/api/select", { router: r });
  if (lastFrame) drawFrame(lastFrame);
}

// ------------------------------------------------------------ topology
const NS = "http://www.w3.org/2000/svg";
function el(tag, attrs, parent) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
}
function buildTopology() {
  const svg = $("topology"); svg.innerHTML = "";
  const gE = el("g", {}, svg), gN = el("g", {}, svg);
  for (const e of CFG.edges) {
    const a = CFG.nodes[e.a], b = CFG.nodes[e.b];
    const base = el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: "#23304d",
      "stroke-width": 2 + Math.log10(e.mbps / 100) * 3, class: "edge" }, gE);
    el("title", {}, base).textContent = `R${e.a}–R${e.b}: ${e.mbps} Mbps, ${e.delay} ms`;
    e.legit = el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: "#38bdf8", "stroke-width": 0,
      class: "edge", opacity: .85 }, gE);
    e.attack = el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: "#ef4444", "stroke-width": 0,
      class: "edge", opacity: .9 }, gE);
    e.detour = el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: "#a78bfa", "stroke-width": 3,
      "stroke-dasharray": "8 6", opacity: 0 }, gE);
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
    e.label = el("text", { x: mx, y: my - 6, class: "tag" }, gE);
  }
  for (const n of CFG.nodes) {
    const g = el("g", { class: "node", transform: `translate(${n.x},${n.y})` }, gN);
    n.ring = el("circle", { r: 30, fill: "none", stroke: "none", "stroke-width": 3 }, g);
    n.sel = el("circle", { r: 36, class: "sel", opacity: 0 }, g);
    n.body = el("circle", { r: 22, fill: ACOL[0], class: "body" }, g);
    el("text", {}, g).textContent = n.id;
    n.tag = el("text", { y: 44, class: "tag" }, g);
    n.body.addEventListener("click", () => selectRouter(n.id));
    el("title", {}, n.body).textContent = `Router ${n.id} — click for SHAP explanation`;
  }
}

function drawFrame(f) {
  const s = f.sims[view];
  const total = (k) => { const v = s.links[k]; return v ? v[0] + v[1] : 0; };
  for (const e of CFG.edges) {
    const key = `${e.a}-${e.b}`, v = s.links[key] || [0, 0];
    // width ~ log of packets per 100 ms on the link; colour split legit/attack
    const w = (n) => n > 0 ? Math.min(16, 1.5 + 2.2 * Math.log10(1 + n)) : 0;
    e.legit.setAttribute("stroke-width", w(v[0]));
    e.attack.setAttribute("stroke-width", w(v[1]) * 0.75);
    e.label.textContent = total(key) > 0 ? `${Math.round(total(key) * 10 / 1000)}k pps` : "";
    e.detour.setAttribute("opacity", 0);
  }
  const rr = new Set(s.reroute || []);
  for (const r of rr) {
    const nh = s.next_hops[r];
    const e = CFG.edges.find(e => (e.a === r && e.b === nh) || (e.b === r && e.a === nh));
    if (e) e.detour.setAttribute("opacity", 1);
  }
  for (const n of CFG.nodes) {
    const a = view === "shield" ? f.actions[n.id] : 0;
    n.body.setAttribute("fill", ACOL[a]);
    n.sel.setAttribute("opacity", n.id === selected ? 1 : 0);
    let tag = "", ring = "none";
    if (scenario.attack && n.id === scenario.entry) { tag = "attack entry"; ring = "#ef4444"; }
    if (n.id === scenario.target) { tag = "protected target"; ring = "#22c55e"; }
    if (rr.has(n.id)) { tag = "rerouting"; ring = "#a78bfa"; }
    n.ring.setAttribute("stroke", ring); n.tag.textContent = tag;
  }
  // agent chips
  document.querySelectorAll(".agent").forEach((chip, i) => {
    const a = f.actions[i];
    chip.style.borderColor = ACOL[a];
    chip.innerHTML = `<b>R${i}</b><span style="color:${ACOL[a]}">${CFG.actions[a]}</span>`;
  });
}

function buildAgents() {
  $("agents").innerHTML = CFG.nodes.map(n => `<div class="agent${n.id === 0 ? " sel" : ""}"></div>`).join("");
  document.querySelectorAll(".agent").forEach((c, i) => c.onclick = () => selectRouter(i));
}

// ------------------------------------------------------------ tiles
const TILES = [
  ["legit", "Legit traffic delivered", v => (100 * v).toFixed(1) + "%", true],
  ["attack_reach", "Attack reaching target", v => (100 * v).toFixed(1) + "%", false],
  ["detection", "Attack traffic mitigated", v => (100 * v).toFixed(1) + "%", true],
  ["fpr", "Legit traffic filtered (FPR)", v => (100 * v).toFixed(2) + "%", false],
];
function buildTiles() {
  $("tiles").innerHTML = TILES.map(([k, label]) =>
    `<div class="tile"><div class="k">${label}</div><div class="v" id="t-${k}"></div></div>`).join("") +
    `<div class="tile"><div class="k">Fast tier (10 ms)</div><div class="v" id="t-fast"></div></div>` +
    `<div class="tile"><div class="k">Routers mitigating</div><div class="v" id="t-mit"></div></div>`;
}
function drawTiles(f) {
  const S = f.sims.shield.cum, U = f.sims.undefended.cum;
  for (const [k, , fmt, higherBetter] of TILES) {
    const better = higherBetter ? S[k] >= U[k] : S[k] <= U[k];
    $(`t-${k}`).innerHTML = `<div><small>SHIELD</small><span class="${better ? "good" : "bad"}">${fmt(S[k])}</span></div>` +
      `<div><small>undefended</small><span>${fmt(U[k])}</span></div>`;
  }
  $("t-fast").innerHTML = `<div><small>flows rate-limited</small><span>${f.sims.shield.fast_tier}</span></div>`;
  const counts = [0, 0, 0, 0, 0]; f.actions.forEach(a => counts[a]++);
  $("t-mit").innerHTML = `<div><small>of 14 routers</small><span>${14 - counts[0]}</span></div>` +
    `<div><small>reroutes</small><span>${(f.sims.shield.reroute || []).length}</span></div>`;
}

// ------------------------------------------------------------ charts
function chart(id, key) {
  const c = $(id), dpr = window.devicePixelRatio || 1;
  const W = c.clientWidth, H = c.clientHeight;
  if (c.width !== W * dpr) { c.width = W * dpr; c.height = H * dpr; }
  const g = c.getContext("2d"); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, W, H);
  if (!hist.length) return;
  const pad = { l: 44, r: 8, t: 8, b: 18 };
  let max = 1e-9;
  for (const h of hist) max = Math.max(max, h.u[key], h.s[key]);
  max *= 1.1;
  const x = i => pad.l + (W - pad.l - pad.r) * i / (HIST - 1);
  const y = v => H - pad.b - (H - pad.t - pad.b) * v / max;
  // attack band
  g.fillStyle = "rgba(239,68,68,.18)";
  hist.forEach((h, i) => { if (h.atk) g.fillRect(x(i) - 1, pad.t, (W - pad.l) / HIST + 1, H - pad.t - pad.b); });
  // run boundaries (a new scenario starts)
  g.strokeStyle = "#8b97b3"; g.setLineDash([3, 3]);
  hist.forEach((h, i) => { if (h.start && i) { g.beginPath(); g.moveTo(x(i), pad.t); g.lineTo(x(i), H - pad.b); g.stroke(); } });
  g.setLineDash([]);
  // grid + labels
  g.strokeStyle = "#23304d"; g.fillStyle = "#8b97b3"; g.font = "10px sans-serif"; g.lineWidth = 1;
  for (let k = 0; k <= 4; k++) {
    const v = max * k / 4, yy = y(v);
    g.beginPath(); g.moveTo(pad.l, yy); g.lineTo(W - pad.r, yy); g.stroke();
    g.fillText(v >= 1000 ? (v / 1000).toFixed(0) + "k" : v < 1 ? v.toFixed(2) : v.toFixed(0), 4, yy + 3);
  }
  g.fillText("last 30 s", W - 56, H - 4);
  for (const [side, col] of [["u", "#f87171"], ["s", "#22c55e"]]) {
    g.strokeStyle = col; g.lineWidth = 2; g.beginPath();
    hist.forEach((h, i) => i ? g.lineTo(x(i), y(h[side][key])) : g.moveTo(x(i), y(h[side][key])));
    g.stroke();
  }
}

// ------------------------------------------------------------ SHAP
function drawShap(e) {
  if (e.router !== selected) return;
  $("shap-decision").innerHTML = `Router ${e.router} chose <span style="color:${ACOL[e.action]}">${e.action_name}</span>` +
    ` <small style="color:#8b97b3">(step ${e.step}, Q = ${e.q.toFixed(3)} vs normal ${e.base.toFixed(3)})</small>`;
  const m = Math.max(1e-6, ...e.phi.map(Math.abs));
  const order = e.phi.map((v, i) => i).sort((a, b) => Math.abs(e.phi[b]) - Math.abs(e.phi[a]));
  $("shap-bars").innerHTML = order.map(i => {
    const v = e.phi[i], w = 50 * Math.abs(v) / m;
    const style = v >= 0 ? `left:50%;width:${w}%;background:#f97316` : `left:${50 - w}%;width:${w}%;background:#38bdf8`;
    return `<div class="bar"><span>${CFG.features[i]} <small style="color:#8b97b3">${e.obs[i].toFixed(2)}</small></span>` +
      `<div class="track"><div class="fill" style="${style}"></div></div><span class="val">${v >= 0 ? "+" : ""}${v.toFixed(3)}</span></div>`;
  }).join("");
  $("shap-text").textContent = e.text;
  $("shap-lag").textContent = `orange pushes toward ${e.action_name}, blue against · explanation ready ${e.lag_ms.toFixed(0)} ms after the decision (compute ${e.latency_ms.toFixed(0)} ms)`;
}

// ------------------------------------------------------------ log + summary
function log(msg, t) {
  const li = document.createElement("li");
  li.innerHTML = `<span class="t">${t !== undefined ? t.toFixed(1) + " s" : ""}</span>${msg}`;
  $("log").prepend(li);
  while ($("log").children.length > 200) $("log").lastChild.remove();
}
function showSummary(u, s) {
  const rows = [["Attack type", x => x.attack ? CFG.flavors[x.flavor] : "none"],
    ["Legit survival during attack", x => (100 * x.survival).toFixed(1) + "%"],
    ["Legit delivered (episode)", x => (100 * x.legit_delivered).toFixed(1) + "%"],
    ["Attack reaching target", x => (100 * x.attack_reached).toFixed(1) + "%"],
    ["Detection rate", x => (100 * x.detection_rate).toFixed(1) + "%"],
    ["False-positive rate", x => (100 * x.false_positive_rate).toFixed(2) + "%"],
    ["Fast-tier detection (MTTD)", x => x.mttd_fast_ms >= 0 ? x.mttd_fast_ms.toFixed(0) + " ms" : "–"],
    ["First MARL mitigation", x => x.mtt_marl_ms >= 0 ? x.mtt_marl_ms.toFixed(0) + " ms" : "–"],
    ["Mean legit delay", x => x.legit_delay_ms.toFixed(1) + " ms"],
    ["Total reward", x => x.total_reward.toFixed(1)]];
  $("summary-table").innerHTML = `<tr><th></th><th>Undefended</th><th>SHIELD</th></tr>` +
    rows.map(([k, f]) => `<tr><td>${k}</td><td>${f(u)}</td><td>${f(s)}</td></tr>`).join("");
  $("summary").hidden = false;
}

// ------------------------------------------------------------ stream
function setStatus(f) {
  const s = f.sims.shield, p = $("status-pill");
  let cls = "normal", txt = "Normal traffic";
  if (s.t < 3.0 && (scenario.attack || scenario.flash)) { cls = "warm"; txt = "Learning baselines"; }
  if (s.flash_active) { cls = "flash"; txt = "Flash crowd"; }
  if (s.attack_active) { cls = "attack"; txt = `${CFG.flavors[scenario.flavor]} in progress`; }
  p.className = "pill " + cls; p.textContent = txt;
  $("simtime").textContent = s.t.toFixed(1);
}

function connect() {
  const es = new EventSource("/stream");
  es.addEventListener("episode", ev => {
    const d = JSON.parse(ev.data); scenario = d.scenario; prevActions = null; newRun = true;
    if (d.scenario.attack)
      log(`▶ ${CFG.flavors[d.scenario.flavor]} scheduled: R${d.scenario.entry} → R${d.scenario.target}, ` +
          `${Math.round(d.scenario.intensity * 100)}% intensity, ${d.scenario.attack_duration}s` +
          (d.scenario.attack_pattern ? `, ${["constant", "pulsing", "ramp-up"][d.scenario.attack_pattern]}` : "") +
          (d.scenario.flash ? " + flash crowd" : ""), 0);
    else if (d.scenario.flash) log(`▶ legit flash crowd toward R${d.scenario.target}`, 0);
    else log("▶ normal traffic", 0);
  });
  es.addEventListener("step", ev => {
    const f = JSON.parse(ev.data); lastFrame = f;
    const U = f.sims.undefended, S = f.sims.shield;
    hist.push({ t: S.t, atk: S.attack_active, start: newRun,
      u: { legit: U.legit_mbps, attack: U.attack_pps, queue: U.queue },
      s: { legit: S.legit_mbps, attack: S.attack_pps, queue: S.queue } });
    newRun = false;
    if (hist.length > HIST) hist.shift();
    setStatus(f); drawFrame(f); drawTiles(f);
    chart("c-legit", "legit"); chart("c-attack", "attack"); chart("c-queue", "queue");
    if (prevActions) f.actions.forEach((a, i) => {
      if (a !== prevActions[i]) log(`R${i}: ${CFG.actions[prevActions[i]]} → <b style="color:${ACOL[a]}">${CFG.actions[a]}</b>`, S.t);
    });
    prevActions = f.actions;
    if (S.summary && U.summary) {
      showSummary(U.summary, S.summary);
      log(`■ episode finished — SHIELD reward ${S.summary.total_reward.toFixed(1)} vs undefended ${U.summary.total_reward.toFixed(1)}`, S.t);
    }
  });
  es.addEventListener("shap", ev => drawShap(JSON.parse(ev.data)));
  es.onerror = () => { $("status-pill").textContent = "reconnecting…"; $("status-pill").className = "pill"; };
}
window.addEventListener("resize", () => { chart("c-legit", "legit"); chart("c-attack", "attack"); chart("c-queue", "queue"); });
