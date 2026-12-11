/* ARIXA Live Lab: polls /api/live/updates/ and draws servers, lanes, the attack path and alerts. */
(function () {
  "use strict";
  const POLL_MS = 2000;
  const MAX_EVENTS = 6000;
  const HOST_ORDER = ["web01", "bastion", "db01"];
  const SEV_RANK = { CRITICAL: 0, HIGH: 1, WARN: 2, INFO: 3 };
  const SEV_COLOR = { CRITICAL: "#EF4444", HIGH: "#F97316", WARN: "#EAB308", INFO: "#64748B" };

  const state = { events: [], byId: new Map(), maxId: 0, flagged: new Set(), alerts: [], seenAlerts: null,
                  mode: "utc", data: null, points: [] };
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[c]));

  // ---------------------------------------------------------------- data
  async function poll(fromStart) {
    if (fromStart) {
      state.events = []; state.byId.clear(); state.maxId = 0;
    }
    let more = true, data = null;
    while (more) {
      const r = await fetch(`/api/live/updates/?since=${state.maxId}`, { headers: { "X-Requested-With": "XMLHttpRequest" } });
      if (r.status === 401) { location.href = "/login/?next=/live/"; return; }
      if (!r.ok) throw new Error(`updates: HTTP ${r.status}`);
      data = await r.json();
      for (const e of data.events) {
        if (!state.byId.has(e.id)) { state.events.push(e); state.byId.set(e.id, e); }
        if (e.id > state.maxId) state.maxId = e.id;
      }
      more = data.events.length >= 400;
    }
    // A re-parse (clock fix) or a reset replaces rows: start over when the counts disagree.
    if (!fromStart && state.events.length !== data.events_total) return poll(true);
    if (state.events.length > MAX_EVENTS) {
      for (const e of state.events.splice(0, state.events.length - MAX_EVENTS)) state.byId.delete(e.id);
    }
    state.flagged = new Set(data.flagged_ids);
    state.data = data;
    render();
  }

  function loop() {
    poll(false).catch((err) => { $("lab-job").textContent = String(err); })
      .finally(() => setTimeout(loop, POLL_MS));
  }

  // ---------------------------------------------------------------- helpers
  function timeOf(e) {
    if (state.mode === "utc") return Date.parse(e.utc);
    return e.written ? Date.parse(e.written + "Z") : NaN;   // wall-clock text, read as if one zone
  }
  function hms(ms, withDate) {
    const d = new Date(ms).toISOString();
    return withDate ? d.slice(5, 10) + " " + d.slice(11, 19) : d.slice(11, 19);
  }
  function shownTime(e) {
    if (state.mode === "utc") return hms(Date.parse(e.utc)) + " UTC";
    if (!e.written) return "-";
    return e.written.slice(11) + (e.written_zone ? " " + e.written_zone : " (no zone)");
  }
  function hosts() {
    const seen = new Set(state.events.map((e) => e.host));
    for (const s of (state.data?.live.sources || [])) seen.add(s.host);
    return [...seen].sort((a, b) => {
      const ia = HOST_ORDER.indexOf(a), ib = HOST_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
  }

  // ---------------------------------------------------------------- render
  function render() {
    renderBadge(); renderLab(); renderServers(); renderClock(); renderLanes(); renderPath(); renderAlerts(); renderFeed();
  }

  function renderBadge() {
    const src = state.data.live.sources;
    const active = src.filter((s) => s.seconds_since_last != null && s.seconds_since_last < 15);
    const rate = active.reduce((n, s) => n + s.lines_per_second, 0);
    const b = $("live-badge");
    if (active.length) {
      b.className = "live-badge on";
      b.textContent = `● LIVE · ${active.length} source${active.length > 1 ? "s" : ""} · ${rate.toFixed(1)} lines/s`;
    } else {
      b.className = "live-badge idle";
      b.textContent = src.length ? "● No new lines" : "● Waiting for logs";
    }
    $("event-count").textContent = state.data.events_total;
  }

  function renderLab() {
    const lab = state.data.lab;
    const btns = document.querySelectorAll("[data-lab]");
    if (!lab.enabled) {
      $("lab-buttons").style.display = "none";
      $("attack-steps").style.display = "none";
      const off = $("lab-off");
      off.style.display = "block";
      off.textContent = "Lab controls are only available on the computer running ARIXA with Docker (they are off on the hosted copy). " +
        "Servers can still stream here with the agent below.";
      return;
    }
    if (!lab.docker) {
      $("lab-off").style.display = "block";
      $("lab-off").textContent = "Docker was not found. Install Docker Desktop and start it, then reload this page.";
    }
    const running = Object.fromEntries(lab.containers.map((c) => [c.service, c.state === "running"]));
    const anyUp = lab.containers.some((c) => c.state === "running");
    const busy = lab.job.running;
    for (const b of btns) {
      const a = b.dataset.lab;
      b.disabled = busy || (a === "attack" && (!running.attacker || lab.attack.running)) || ((a === "stop") && !anyUp);
    }
    const job = lab.job;
    let text = "";
    if (job.action) {
      const what = { up: "Starting the lab", down: "Stopping the lab" }[job.action];
      text = busy ? `${what}… (first start builds the images, a few minutes)\n` :
        `${what}: ${job.ok ? "done" : "failed"}\n`;
      text += job.output.slice(busy ? -6 : (job.ok ? 0 : -8)).join("\n");
      if (!busy && job.ok) text = text.split("\n")[0];
    }
    $("lab-job").textContent = text;
    const at = lab.attack;
    document.querySelectorAll("#attack-steps .step").forEach((el) => {
      const n = +el.dataset.step;
      el.classList.toggle("done", at.step > n || (at.step === n && !at.running));
      el.classList.toggle("now", at.running && at.step === n);
    });
  }

  function renderServers() {
    const lab = state.data.lab;
    const cont = Object.fromEntries(lab.containers.map((c) => [c.service, c]));
    const bySource = state.data.live.sources;
    const last = {};
    for (const e of state.events) last[e.host] = e;
    const cards = [];
    for (const h of hosts()) {
      const srcs = bySource.filter((s) => s.host === h);
      const c = cont[h];
      const quiet = srcs.length && srcs.every((s) => s.seconds_since_last == null || s.seconds_since_last > 15);
      const st = c ? (c.state === "running" ? (quiet ? ["quiet", "no new lines"] : ["up", "running"]) : ["down", c.state])
                   : (quiet ? ["quiet", "no new lines"] : ["up", "streaming"]);
      const s0 = srcs[0] || {};
      const lines = srcs.reduce((n, s) => n + s.lines, 0);
      const rate = srcs.reduce((n, s) => n + s.lines_per_second, 0);
      const segs = srcs.reduce((n, s) => n + s.segments, 0);
      cards.push(`<div class="srv"><div class="name">${esc(h)}<span class="state ${st[0]}">${esc(st[1])}</span></div>
        <div class="meta">${esc(s0.timezone || "")}${s0.skew_seconds ? ` · clock fix <b>${s0.skew_seconds > 0 ? "+" : ""}${s0.skew_seconds} s</b>` : ""}<br>
        ${lines.toLocaleString()} lines · ${rate.toFixed(1)}/s · ${segs} sealed segment${segs === 1 ? "" : "s"}<br>
        ${srcs.map((s) => esc(s.source.split("/")[1])).join(", ")}</div>
        <div class="last" title="${esc(last[h]?.raw)}">${esc(last[h]?.raw || "")}</div></div>`);
    }
    for (const name of ["attacker", "normal-traffic"]) {
      const c = cont[name];
      if (!c) continue;
      const up = c.state === "running";
      cards.push(`<div class="srv"><div class="name">${esc(name)}<span class="state ${up ? "up" : "down"}">${esc(c.state)}</span></div>
        <div class="meta">${name === "attacker" ? "203.0.113.66, outside network" : "office host 10.20.0.20, admin logins + browsing"}</div></div>`);
    }
    $("servers").innerHTML = cards.join("") || `<p class="live-note">No servers yet. Start the lab, or point an agent at this ARIXA.</p>`;
  }

  function renderClock() {
    const box = $("clock-banner");
    const f = (state.data.clock || []).filter((x) => x.status === "suggest");
    const fixed = (state.data.clock || []).filter((x) => x.status === "consistent" && x.applied_skew);
    if (f.length) {
      const x = f[0];
      box.className = "card live-card clock-banner";
      box.innerHTML = `<div><b>&#128336; ${esc(x.source.split("/")[0])}'s clock is off by ${x.suggested_skew > 0 ? "+" : ""}${x.suggested_skew} s</b>
        <div class="live-note" style="margin:3px 0 0">${esc(x.explain || "")} Until this is applied, its events sit in the wrong place in the timeline and cross-server rules can miss them.</div></div>
        <button class="btn btn-primary" id="clock-apply" data-source="${esc(x.source)}">Apply ${x.suggested_skew > 0 ? "+" : ""}${x.suggested_skew} s</button>`;
      box.style.display = "flex";
    } else if (fixed.length) {
      box.className = "card live-card clock-banner ok";
      box.innerHTML = fixed.map((x) => `<div>&#10004; <b>${esc(x.source)}</b> corrected by ${x.applied_skew > 0 ? "+" : ""}${x.applied_skew} s; new lines use the same fix. Recorded in the chain of custody.</div>`).join("");
      box.style.display = "flex";
    } else {
      box.style.display = "none";
    }
  }

  function renderLanes() {
    const wrap = $("lanes");
    const W = Math.max(wrap.clientWidth, 600), LEFT = 130, RIGHT = 16, TOP = 8, LANE = 52, AXIS = 24;
    const hs = hosts();
    const evs = state.events.filter((e) => !Number.isNaN(timeOf(e)));
    $("time-note").textContent = state.mode === "utc"
      ? "Every line converted to UTC with its server's time zone and clock fix. Cross-server order is now real."
      : "Each line placed at the clock text its server wrote (local time, no zone, wrong clock included). This is what reading the raw files side by side gives you.";
    if (!evs.length || !hs.length) {
      wrap.innerHTML = `<svg height="70"><text class="empty" x="12" y="38">No events yet. Start the lab and the lines appear here as they are written.</text></svg>`;
      state.points = [];
      return;
    }
    let t0 = Infinity, t1 = -Infinity;
    for (const e of evs) { const t = timeOf(e); if (t < t0) t0 = t; if (t > t1) t1 = t; }
    if (t1 - t0 < 60000) { t1 = t0 + 60000; }
    const pad = (t1 - t0) * 0.03; t0 -= pad; t1 += pad;
    const H = TOP + hs.length * LANE + AXIS;
    const x = (t) => LEFT + ((t - t0) / (t1 - t0)) * (W - LEFT - RIGHT);
    const lane = Object.fromEntries(hs.map((h, i) => [h, i]));
    const tz = {};
    for (const s of state.data.live.sources) tz[s.host] = s.timezone;
    const parts = [`<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="Events per server over time">`];
    hs.forEach((h, i) => {
      const y = TOP + i * LANE;
      parts.push(`<rect class="lane-bg" x="${LEFT}" y="${y + 4}" width="${W - LEFT - RIGHT}" height="${LANE - 8}" rx="6"/>`,
        `<text class="lane-label" x="8" y="${y + LANE / 2}">${esc(h)}</text>`,
        `<text class="lane-sub" x="8" y="${y + LANE / 2 + 14}">${esc(tz[h] || "")}</text>`);
    });
    const span = t1 - t0, step = niceStep(span / 6);
    for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) {
      const xx = x(t);
      parts.push(`<line class="grid" x1="${xx}" x2="${xx}" y1="${TOP}" y2="${H - AXIS + 2}"/>`,
        `<text class="axis" x="${xx}" y="${H - 8}" text-anchor="middle">${hms(t, span > 20 * 3600e3)}</text>`);
    }
    state.points = [];
    const sorted = evs.slice().sort((a, b) => (state.flagged.has(a.id) - state.flagged.has(b.id)) || (SEV_RANK[b.severity] - SEV_RANK[a.severity]));
    for (const e of sorted) {
      if (!(e.host in lane)) continue;
      const cx = x(timeOf(e)), cy = TOP + lane[e.host] * LANE + LANE / 2 - 4;
      const flag = state.flagged.has(e.id);
      const r = flag ? 6.5 : (e.severity === "INFO" ? 3.5 : 5);
      parts.push(`<circle class="ev${flag ? " flag" : ""}" cx="${cx.toFixed(1)}" cy="${cy}" r="${r}" fill="${SEV_COLOR[e.severity] || "#64748B"}"` +
        `${!flag && e.severity === "INFO" ? ' fill-opacity="0.55"' : ""}/>`);
      state.points.push({ x: cx, y: cy, e });
    }
    parts.push(`<text class="axis" x="${LEFT}" y="${H - 8}" text-anchor="start" dx="-${LEFT - 8}">${state.mode === "utc" ? "UTC" : "as written"}</text></svg>`);
    wrap.innerHTML = parts.join("");
  }

  function niceStep(raw) {
    const steps = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400].map((s) => s * 1000);
    return steps.find((s) => s >= raw) || 86400e3;
  }

  function renderPath() {
    const rows = state.events.filter((e) => state.flagged.has(e.id) && !Number.isNaN(timeOf(e)))
      .sort((a, b) => timeOf(a) - timeOf(b) || a.id - b.id);
    // Mark a line whose place differs from its true (UTC) place, so the broken order is visible.
    const trueOrder = rows.slice().sort((a, b) => Date.parse(a.utc) - Date.parse(b.utc) || a.id - b.id).map((e) => e.id);
    const body = rows.slice(-120).map((e, i) => {
      const k = rows.length > 120 ? rows.length - 120 + i : i;
      const moved = state.mode === "written" && trueOrder[k] !== e.id;
      return `<tr><td>${k + 1}</td><td class="mono${moved ? " late" : ""}" title="${moved ? "Out of order: this is not where it really happened" : ""}">${esc(shownTime(e))}</td>` +
        `<td>${esc(e.host)}</td><td><span class="sevtag" style="color:${SEV_COLOR[e.severity]}">${esc(e.severity)}</span> ${esc(e.summary)}</td></tr>`;
    }).join("");
    $("path-table").tBodies[0].innerHTML = body || `<tr><td colspan="4" class="live-note">Nothing flagged yet.</td></tr>`;
  }

  function renderAlerts() {
    const list = state.data.alerts.slice().sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || String(b.last_seen).localeCompare(String(a.last_seen)));
    const keys = list.map((a) => a.rule + "|" + a.description);
    const before = state.seenAlerts;
    $("alert-count").textContent = list.length;
    $("alerts").innerHTML = list.map((a, i) => {
      const isNew = before && !before.has(keys[i]);
      return `<div class="alert${isNew ? " new" : ""}" style="--c:${SEV_COLOR[a.severity]}">
        <div class="t"><span>${esc(a.title)}</span><span class="sevtag" style="color:${SEV_COLOR[a.severity]}">${esc(a.severity)}</span></div>
        <div class="d">${esc(a.description)}</div>
        <div class="r">${esc(a.rule)}${a.mitre ? " · " + esc(a.mitre) : ""} · ${esc((a.first_seen || "").replace("T", " "))}</div></div>`;
    }).join("") || `<p class="live-note">No alerts yet.</p>`;
    state.seenAlerts = new Set(keys);
  }

  let lastFeedTop = 0;
  function renderFeed() {
    const rows = state.events.slice(-80).reverse();
    $("feed-table").tBodies[0].innerHTML = rows.map((e) =>
      `<tr class="${e.id > lastFeedTop && lastFeedTop ? "new" : ""}"><td class="mono">${esc(e.written ? e.written.slice(11) + (e.written_zone ? " " + e.written_zone : "") : "-")}</td>` +
      `<td class="mono">${esc(hms(Date.parse(e.utc)))}</td><td>${esc(e.host)}</td>` +
      `<td><span class="sevtag" style="color:${SEV_COLOR[e.severity]}">${esc(e.severity)}</span></td><td class="raw">${esc(e.raw)}</td></tr>`).join("");
    if (rows.length) lastFeedTop = rows[0].id;
  }

  // ---------------------------------------------------------------- events
  document.addEventListener("click", async (ev) => {
    const lab = ev.target.closest("[data-lab]");
    if (lab) {
      const action = lab.dataset.lab;
      if (action === "reset" && !confirm("Stop the lab and clear the timeline? Evidence copies and the custody log are kept.")) return;
      lab.disabled = true;
      const r = await fetch(`/api/lab/${action}/`, { method: "POST" });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) $("lab-job").textContent = d.error || `Failed (HTTP ${r.status})`;
      if (action === "reset") setTimeout(() => poll(true), 2000);
      return;
    }
    if (ev.target.id === "clock-apply") {
      const b = ev.target;
      b.disabled = true; b.textContent = "Re-reading the sealed evidence…";
      const r = await fetch("/api/clock-apply/", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source: b.dataset.source }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) { b.textContent = d.error || "Failed"; return; }
      await poll(true);
      return;
    }
    const seg = ev.target.closest(".seg-btn");
    if (seg) {
      state.mode = seg.dataset.mode;
      document.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === seg));
      if (state.data) { renderLanes(); renderPath(); }
      return;
    }
    if (ev.target.id === "show-agent") {
      const r = await fetch("/api/live/agent/");
      const d = await r.json();
      const pre = $("agent-cmd");
      pre.textContent = `python3 arixa_agent.py --url ${d.ingest_url.replace(/\/api\/live\/ingest\/$/, "")} \\\n` +
        `  --token ${d.token} \\\n  --follow /var/log/auth.log=$(hostname)/auth.log \\\n` +
        `  --follow /var/log/nginx/access.log=$(hostname)/access.log\n\n` +
        `# Replay a saved log instead (no live server needed):\n` +
        `python3 arixa_agent.py --url ... --token ... --replay old_auth.log=db01/auth.log --rate 20`;
      pre.style.display = "block";
    }
  });

  // Hover tooltip on the lanes: nearest dot within 10 px.
  $("lanes").addEventListener("mousemove", (ev) => {
    const svg = $("lanes").querySelector("svg");
    const tip = $("tip");
    if (!svg || !state.points.length) { tip.style.display = "none"; return; }
    const box = svg.getBoundingClientRect();
    const scale = (svg.viewBox.baseVal.width || box.width) / box.width;
    const mx = (ev.clientX - box.left) * scale, my = (ev.clientY - box.top) * scale;
    let best = null, bd = 100;
    for (const p of state.points) {
      const d = (p.x - mx) ** 2 + (p.y - my) ** 2;
      if (d < bd) { bd = d; best = p; }
    }
    if (!best) { tip.style.display = "none"; return; }
    const e = best.e;
    tip.innerHTML = `<b>${esc(e.host)}</b> · ${esc(e.severity)}${state.flagged.has(e.id) ? " · in an alert" : ""}<br>` +
      `As written: ${esc(e.written ? e.written.replace("T", " ") + (e.written_zone ? " " + e.written_zone : " (no zone)") : "-")}<br>` +
      `UTC: ${esc(e.utc.replace("T", " "))}<br>${esc(e.summary)}<div class="raw">${esc(e.raw)}</div>`;
    tip.style.display = "block";
    tip.style.left = Math.min(ev.clientX + 14, innerWidth - 480) + "px";
    tip.style.top = (ev.clientY + 14) + "px";
  });
  $("lanes").addEventListener("mouseleave", () => { $("tip").style.display = "none"; });
  addEventListener("resize", () => state.data && renderLanes());

  loop();
})();
