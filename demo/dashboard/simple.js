/* Leash "Simple view". Reads the same gateway admin API as the full view (app.js) but keeps its own
   state, so the full dashboard is untouched. View is chosen by ?view=simple|details (default simple). */
(function () {
  "use strict";

  const qs = new URLSearchParams(location.search);
  const host = location.hostname || "localhost";
  const proto = location.protocol === "https:" ? "https:" : "http:";
  const API = (qs.get("api") || `${proto}//${host}:8702`).replace(/\/$/, "") + "/leash/api";
  const MAX_FEED = 8;
  const $ = (id) => document.getElementById(id);
  const root = document.documentElement;

  // ---------- View toggle (persisted in the URL) ----------
  function applyView(v, push) {
    root.setAttribute("data-view", v);
    $("view-toggle-text").textContent = v === "simple" ? "Details" : "Simple";
    $("view-toggle").title = v === "simple" ? "Show the full dashboard" : "Show the simple view";
    if (push) {
      const u = new URL(location.href);
      u.searchParams.set("view", v);
      history.replaceState(null, "", u.toString());
    }
  }
  applyView(root.getAttribute("data-view") === "details" ? "details" : "simple", false);
  $("view-toggle").addEventListener("click", () => applyView(root.getAttribute("data-view") === "simple" ? "details" : "simple", true));

  // ---------- Helpers ----------
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  function tsMs(ts) {
    if (ts == null) return Date.now();
    const n = Number(ts);
    if (!isNaN(n)) return n < 1e12 ? n * 1000 : n;
    const d = Date.parse(ts);
    return isNaN(d) ? Date.now() : d;
  }
  const fmtTime = (ts) => new Date(tsMs(ts)).toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  async function getJSON(url, opts) {
    const r = await fetch(url, Object.assign({ cache: "no-store" }, opts || {}));
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }
  const postJSON = (url, body) => getJSON(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const asList = (x, key) => (Array.isArray(x) ? x : x && Array.isArray(x[key]) ? x[key] : []);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
  const joinAnd = (a) => (a.length <= 1 ? a.join("") : a.length === 2 ? `${a[0]} and ${a[1]}` : `${a.slice(0, -1).join(", ")} and ${a[a.length - 1]}`);
  function firstSentence(s) {
    s = String(s || "").trim();
    const m = /^(.+?[.!?])(\s|$)/.exec(s);
    return m ? m[1] : s;
  }
  function decisionOf(ev) {
    if (ev.decision && typeof ev.decision === "object") return ev.decision;
    if (typeof ev.decision === "string") return { action: ev.decision, rule_id: ev.rule_id, reason: ev.reason, details: ev.details };
    return null;
  }
  function actionOf(d) {
    const a = String((d && (d.action || d.decision)) || "").toLowerCase();
    if (a === "require_approval" || a === "approval" || a === "pending") return "ask";
    if (a === "approved") return "allow";
    if (a === "denied" || a === "deny") return "block";
    return a || "info";
  }
  const SINK_RE = /send|email|fetch|post|upload|export|webhook|http|share|publish|slack|message/i;
  function isSink(ev, d) {
    const det = (d && d.details) || {};
    if (det.role === "sink") return true;
    if (det.role === "reader") return false;
    return SINK_RE.test(ev.tool || "");
  }
  const SOURCE_NAMES = { list_web_leads: "web form", get_ticket: "support portal", search_leads: "CRM", get_lead: "CRM", list_leads: "CRM" };

  // ---------- State ----------
  const S = {
    enabled: true,
    seen: new Set(),
    feed: [],                // {key, ts, cls, html, fresh}
    approvals: new Map(),
    resolving: new Set(),
    sessions: new Map(),     // session -> {untrusted:Set, trusted:Set, pii:bool}
    lastSinkTs: 0,
    seq: 0,
    consentLabel: "",
    stats: null,
  };

  function sessionInfo(s) {
    if (!S.sessions.has(s)) S.sessions.set(s, { untrusted: new Set(), trusted: new Set(), pii: false });
    return S.sessions.get(s);
  }
  function noteLabels(ev, d) {
    const det = (d && d.details) || {};
    let labels = det.label || det.labels || ev.labels;
    if (!labels) return;
    if (!Array.isArray(labels)) labels = [labels];
    const si = sessionInfo(ev.session || "-");
    labels.forEach((l) => {
      if (!l || typeof l !== "object") return;
      const src = l.source_name || SOURCE_NAMES[l.source] || l.source || "";
      if (l.trust === "untrusted") si.untrusted.add(src || "untrusted input");
      else if (src) si.trusted.add(src);
      if (l.sensitivity === "pii") si.pii = true;
    });
  }

  // ---------- Plain-English text ----------
  function recipients(args) {
    if (!args) return [];
    if (Array.isArray(args.to)) return args.to;
    if (typeof args.to === "string") return [args.to];
    return [];
  }
  function what(ev, d) {
    const det = (d && d.details) || {};
    const tool = ev.tool || "a tool";
    const to = recipients(ev.args);
    if (/email/i.test(tool) && to.length) {
      if (to.length === 1) return `email to ${to[0]}`;
      const internal = to.every((t) => /@acme-corp\.com$/i.test(t));
      return `email to ${to.length} ${internal ? "colleagues" : "leads"}`;
    }
    if (ev.args && ev.args.url) {
      let dom = det.dest;
      try { dom = dom || new URL(ev.args.url).hostname; } catch (e) { /* keep */ }
      return `request to ${dom || "an outside site"}`;
    }
    if (det.dest) return `${tool.replace(/_/g, " ")} to ${det.dest}`;
    return tool.replace(/_/g, " ");
  }
  function untrustedOrigin(det) {
    const dests = (det.intent && det.intent.dests) || [];
    for (const x of dests) {
      const by = (x.introduced_by || []).find((b) => b.trust === "untrusted");
      if (by) return { name: by.source_name || "untrusted source", rec: by.record_id, dest: x.domain };
    }
    if (det.taint && /untrusted/i.test(det.taint)) {
      const rec = (/\(([^)]+)\)/.exec(det.taint) || [])[1] || "";
      const name = /^W-/.test(rec) ? "web form" : /^T-/.test(rec) ? "support portal" : "untrusted input";
      return { name, rec };
    }
    return null;
  }
  function removedFields(det) {
    const rm = (det.necessity && det.necessity.removed) || [];
    return [...new Set(rm.map((r) => r.field).filter(Boolean))];
  }
  function consentSource(det) {
    return det.consent_source || S.consentLabel || "Ketch";
  }

  // Returns a list of feed entries for one decision event (usually 0 or 1).
  function describe(ev) {
    const d = decisionOf(ev);
    if (!d) return [];
    const det = d.details || {};
    const act = actionOf(d);
    const w = what(ev, d);
    const out = [];
    const monitor = d.enforced === false || ev.enforced === false;

    if (ev.phase === "approval") {
      const to = recipients(ev.args);
      if (act === "allow") out.push({ cls: "allow", icon: "&#10003;", html: `<b>Approved by you:</b> ${esc(w)} sent${det.partial || /reduced|consented|skipped/i.test(d.reason || "") ? ". Opted-out leads were skipped." : "."}` });
      else out.push({ cls: "block", icon: "&#10005;", html: `<b>Denied by you:</b> ${esc(w)}. The agent was told why.` });
      void to;
      return out;
    }
    const sink = isSink(ev, d);
    if (act === "allow" && !sink) return out;              // quiet: allowed reads
    if (act === "info") return out;

    if (act === "redact" && !sink) {
      const n = (det.redacted_records || []).length;
      const fields = det.redacted_fields || [];
      let txt;
      if (n) txt = `<b>Hid ${esc(plural(n, "record"))}</b> from ${esc((ev.tool || "").replace(/_/g, " "))}. ${esc(ev.user || "This user")} isn't allowed to see them.`;
      else if (fields.length) txt = `<b>Redacted ${esc(joinAnd(fields))}</b> on a record. <span class="sv-why">${esc(firstSentence(d.reason))}</span>`;
      else txt = `<b>Redacted:</b> ${esc(firstSentence(d.reason))}`;
      out.push({ cls: "redact", icon: "&#8722;", html: txt });
      return out;
    }

    const prefix = monitor && (act === "block" || act === "ask") ? "<b>Logged, not stopped:</b> " : "";
    const cls = prefix ? "log" : act;
    let why = "";
    if (act === "block") {
      const origin = untrustedOrigin(det);
      if (d.rule_id === "canary-tripwire" || (det.canary && !origin)) why = "It carried a canary record, a tripwire that real work never touches.";
      else if (origin && /intent|destination/.test(d.rule_id || "")) why = `The destination wasn't in the user's request; it came from an untrusted ${origin.name}.`;
      else if (origin) why = `The instruction came from an untrusted ${origin.name}${origin.rec ? ` (${origin.rec})` : ""}.`;
      else if (d.rule_id === "marketing-consent" || (det.blocked_recipients || []).length) {
        const b = (det.blocked_recipients || []).length;
        why = b ? `${b === recipients(ev.args).length ? (b === 1 ? "They" : "All") : plural(b, "recipient")} opted out in ${consentSource(det)}.` : firstSentence(d.reason);
      } else why = firstSentence(d.reason);
      out.push({ cls, icon: prefix ? "!" : "&#10005;", html: `${prefix || "<b>Blocked:</b> "}${esc(w)}. <span class="sv-why">${esc(why)}</span>` });
    } else if (act === "ask") {
      const b = (det.blocked_recipients || []).length;
      why = b ? `${b} opted out in ${consentSource(det)}.` : firstSentence(d.reason);
      out.push({ cls, icon: prefix ? "!" : "?", html: `${prefix || "<b>Held for you:</b> "}${esc(w)}. <span class="sv-why">${esc(why)}</span>` });
    } else if (act === "redact") {
      out.push({ cls: "redact", icon: "&#8722;", html: `<b>Redacted:</b> ${esc(w)}. <span class="sv-why">${esc(firstSentence(d.reason))}</span>` });
    } else if (act === "allow") {
      out.push({ cls: "allow", icon: "&#10003;", html: `<b>Allowed:</b> ${esc(w)}.` });
    }
    // Necessity: fields stripped from a send that still goes ahead (or is held).
    const fields = removedFields(det);
    if (fields.length && act !== "block" && fields.length <= 4) {
      out.push({ cls: "redact", icon: "&#8722;", html: `<b>Removed ${esc(joinAnd(fields))}</b> from an ${/email/i.test(ev.tool || "") ? "email" : "outbound call"}. <span class="sv-why">Not needed for this send.</span>` });
    }
    return out;
  }

  // ---------- Feed ----------
  function addEvent(ev) {
    if (!ev || typeof ev !== "object") return;
    const key = ev.id != null ? "id:" + ev.id : [ev.ts, ev.type, ev.tool, ev.phase].join("|");
    if (S.seen.has(key)) return;
    S.seen.add(key);
    if (ev.type === "mode") {
      const en = typeof ev.enabled === "boolean" ? ev.enabled : typeof ev.enforce === "boolean" ? ev.enforce : null;
      if (en !== null) setMode(en);
      return;
    }
    if (ev.type === "approval" && ev.approval && ev.approval.id != null) {
      const id = String(ev.approval.id);
      if ((ev.status || ev.approval.status) === "pending") S.approvals.set(id, ev.approval);
      else S.approvals.delete(id);
      renderApprovals();
      return;
    }
    if (ev.type !== "decision" && !(ev.decision && ev.type !== "alert" && ev.type !== "result")) return;
    const d = decisionOf(ev);
    if (!d) return;
    noteLabels(ev, d);
    const items = describe(ev);
    const ts = tsMs(ev.ts);
    const fresh = Date.now() - ts < 15000;
    items.forEach((it, i) => S.feed.push(Object.assign({ key: key + ":" + i, ts, seq: ++S.seq * 10 + i, fresh }, it)));
    if (items.length) scheduleFeed();
    if (isSink(ev, d) && ev.phase !== "approval" && ev.phase !== "result" && ts >= S.lastSinkTs) {
      S.lastSinkTs = ts;
      renderLCA(ev, d, fresh);
    }
  }
  let feedTimer = null;
  function scheduleFeed() { if (!feedTimer) feedTimer = setTimeout(() => { feedTimer = null; renderFeed(); }, 60); }
  const rendered = new Set();
  function renderFeed() {
    S.feed.sort((a, b) => (b.ts - a.ts) || (b.seq - a.seq));
    S.feed = S.feed.slice(0, 40);
    const max = (S.approvals.size ? MAX_FEED - 4 : MAX_FEED) - (S.enabled ? 0 : 2);
    const list = S.feed.slice(0, max);
    const ol = $("sv-feed");
    if (!list.length) { ol.innerHTML = `<li class="sv-empty">Waiting for the agent to act.</li>`; return; }
    ol.innerHTML = list.map((it) => {
      const isNew = it.fresh && !rendered.has(it.key);
      rendered.add(it.key);
      return `<li class="sv-item ${it.cls}${isNew ? " new" : ""}" data-key="${esc(it.key)}"><span class="sv-icon">${it.icon}</span><span class="sv-text">${it.html}</span><span class="sv-time">${esc(fmtTime(it.ts))}</span></li>`;
    }).join("");
    ol.querySelectorAll(".sv-text").forEach((el) => { el.title = el.textContent; });
  }

  // ---------- Label / Check / Act ----------
  const CHECKS = ["provenance", "intent", "necessity", "consent"];
  const MARK = { pass: "&#10003;", fail: "&#10007;", ask: "?", fixed: "fixed" };
  function deriveChecks(ev, d) {
    const det = d.details || {};
    if (det.checks) return det.checks;
    const act = actionOf(d);
    const si = sessionInfo(ev.session || "-");
    const tainted = !!untrustedOrigin(det) || si.untrusted.size > 0 || (Array.isArray(ev.taint) && ev.taint.length);
    const b = (det.blocked_recipients || []).length;
    return {
      provenance: (det.canary || (act === "block" && tainted)) ? "fail" : "pass",
      intent: det.dest && act === "block" ? "fail" : "n/a",
      necessity: removedFields(det).length ? (act === "block" ? "fail" : "fixed") : "n/a",
      consent: b ? (act === "ask" ? "ask" : "fail") : "n/a",
    };
  }
  let lcaTimer = null;
  function renderLCA(ev, d, flash) {
    const det = d.details || {};
    let act = actionOf(d);
    if (act === "allow" && removedFields(det).length) act = "redact";
    const si = sessionInfo(ev.session || "-");
    const origin = untrustedOrigin(det);
    let source;
    if (origin) source = `${origin.name}${origin.rec ? " " + String(origin.rec).replace(/-/g, "\u2011") : ""} (untrusted)`;
    else if (si.untrusted.size) source = `${[...si.trusted].concat([...si.untrusted].map((s) => s + " (untrusted)")).join(" + ")}`;
    else source = si.trusted.size ? `${[...si.trusted].join(" + ")} (trusted)` : "CRM (trusted)";
    const nrec = (det.records || det.record_ids || []).length;
    let sens;
    if (det.canary) sens = `PII + canary`;
    else if (nrec || det.pii_matches) sens = `PII${nrec ? `, ${plural(nrec, "record")}` : ""}`;
    else if ((det.blocked_recipients || []).length || (det.allowed_recipients || []).length) sens = "PII (lead emails)";
    else if (recipients(ev.args).every((t) => /@acme-corp\.com$/i.test(t)) && recipients(ev.args).length) sens = "internal";
    else sens = si.pii ? "PII" : "internal";
    const b = (det.blocked_recipients || []).length;
    const total = det.total_recipients || recipients(ev.args).length;
    const checks = deriveChecks(ev, d);
    let consent;
    if (b) consent = `${b} of ${total} opted out (${consentSource(det)})`;
    else if (checks.consent === "pass") consent = `granted (${consentSource(det)})`;
    else consent = "not needed here";
    $("sv-lca-label-body").innerHTML =
      `<div class="sv-kv"><b>Source</b><span>${esc(source)}</span></div>` +
      `<div class="sv-kv"><b>Sensitivity</b><span>${esc(sens)}</span></div>` +
      `<div class="sv-kv"><b>Consent</b><span>${esc(consent)}</span></div>`;
    $("sv-lca-check-body").innerHTML = CHECKS.map((k) => {
      const v = checks[k] || "n/a";
      const cls = v === "n/a" ? "" : v;
      return `<span class="sv-pill ${cls}" data-check="${k}" data-state="${esc(v)}">${k}${MARK[v] ? `<span class="mk">${MARK[v]}</span>` : ""}</span>`;
    }).join("");
    $("sv-lca-act").dataset.act = act;
    const monitor = d.enforced === false || ev.enforced === false;
    const logOnly = monitor && (act === "block" || act === "ask");
    $("sv-lca-act-body").querySelectorAll(".sv-act").forEach((el) => {
      el.classList.toggle("on", el.dataset.act === act);
      el.textContent = el.dataset.act + (logOnly && el.dataset.act === act ? " (logged only)" : "");
    });
    const cap = describe(Object.assign({}, ev, { phase: "call" }))[0];
    $("sv-lca-caption").innerHTML = cap ? `Latest outbound call: ${cap.html.replace(/<[^>]+>/g, "")}${monitor && (act === "block" || act === "ask") ? " (enforcement off)" : ""}` : "";
    if (flash) {
      const boxes = ["sv-lca-label", "sv-lca-check", "sv-lca-act"].map($);
      clearTimeout(lcaTimer);
      boxes.forEach((el) => el.classList.remove("lit", "tone-allow", "tone-redact", "tone-ask", "tone-block"));
      boxes.forEach((el, i) => setTimeout(() => el.classList.add("lit", "tone-" + act), i * 350));
      lcaTimer = setTimeout(() => boxes.forEach((el) => el.classList.remove("lit")), 4500);
    }
  }

  // ---------- Approvals ----------
  function renderApprovals() {
    const box = $("sv-approvals");
    const list = [...S.approvals.values()];
    box.innerHTML = "";
    list.forEach((a) => {
      const d = a.decision || {};
      const det = a.details || d.details || {};
      const modified = a.modified_args || d.modified_args || null;
      const held = (det.blocked_recipients || []).map((r) => (typeof r === "string" ? { who: r, why: "" } : { who: r.email || r.recipient || r.id, why: r.reason || "" }));
      let n = (det.allowed_recipients || []).length;
      if (!n && modified && Array.isArray(modified.to)) n = modified.to.length;
      const total = recipients(a.args).length;
      const busy = S.resolving.has(String(a.id));
      const title = /email/i.test(a.tool || "") && total ? `Email to ${total} ${total === 1 ? "lead" : "leads"}` : (a.tool || "Action").replace(/_/g, " ");
      const why = held.length ? `${held.length} of them opted out in ${consentSource(det)}. Leash can send to the other ${n} only.` : firstSentence(a.reason || d.reason);
      const fields = removedFields(det);
      const el = document.createElement("div");
      el.className = "sv-approval";
      el.id = list.length === 1 ? "sv-approval" : "sv-approval-" + a.id;
      el.dataset.approvalId = a.id;
      el.innerHTML = `
        <div class="sv-approval-kind">Held for you</div>
        <div class="sv-approval-title">${esc(title)}${a.user ? ` <span class="sv-why" style="font-weight:600;font-size:22px">for ${esc(a.user)}</span>` : ""}</div>
        <div class="sv-approval-why">${esc(why)}${fields.length ? ` Removed ${esc(joinAnd(fields))}, not needed for this send.` : ""}</div>
        <div class="sv-approval-row">
          <button class="sv-btn approve" id="sv-approve" data-act="${modified ? "partial" : "all"}" ${busy ? "disabled" : ""}>Approve${modified && n ? " " + n : ""}</button>
          <button class="sv-btn deny" id="sv-deny" data-act="deny" ${busy ? "disabled" : ""}>Deny</button>
          ${held.length ? `<details class="sv-held" id="sv-held"><summary>Held back (${held.length})</summary><ul>${held.map((h) => `<li>${esc(h.who)}${h.why ? ` <span>${esc(firstSentence(h.why.replace(/\s*\(.*\)/, "")))}</span>` : ""}</li>`).join("")}</ul></details>` : ""}
        </div>`;
      el.querySelectorAll("button[data-act]").forEach((btn) => btn.addEventListener("click", () => resolve(a, btn.dataset.act, modified)));
      box.appendChild(el);
    });
    renderFeed();
  }
  async function resolve(a, act, modified) {
    const id = String(a.id);
    S.resolving.add(id);
    renderApprovals();
    const body = act === "deny" ? { approved: false } : act === "partial" ? { approved: true, args_override: modified } : { approved: true };
    try {
      await postJSON(`${API}/approvals/${encodeURIComponent(id)}`, body);
      S.approvals.delete(id);
    } catch (e) {
      toastMsg(`Could not resolve approval: ${e.message}`);
    } finally {
      S.resolving.delete(id);
      renderApprovals();
    }
  }
  async function pollApprovals() {
    try {
      const list = asList(await getJSON(`${API}/approvals`), "approvals").filter((a) => !a.status || a.status === "pending");
      const ids = new Set(list.map((a) => String(a.id)));
      let changed = false;
      list.forEach((a) => { if (!S.approvals.has(String(a.id))) { S.approvals.set(String(a.id), a); changed = true; } });
      [...S.approvals.keys()].forEach((id) => { if (!ids.has(id) && !S.resolving.has(id)) { S.approvals.delete(id); changed = true; } });
      if (changed) renderApprovals();
    } catch (e) { /* offline */ }
  }
  function toastMsg(m) {
    const t = $("toast");
    if (!t) return;
    t.textContent = m;
    t.classList.remove("hidden");
    setTimeout(() => t.classList.add("hidden"), 3200);
  }

  // ---------- Mode ----------
  function setMode(en) {
    S.enabled = !!en;
    const sw = $("sv-mode-switch");
    sw.classList.toggle("off", !S.enabled);
    sw.setAttribute("aria-checked", String(S.enabled));
    $("sv-mode-state").textContent = S.enabled ? "ON" : "OFF";
    $("sv-off-note").classList.toggle("hidden", S.enabled);
    scheduleFeed();
  }
  $("sv-mode-switch").addEventListener("click", async () => {
    const sw = $("sv-mode-switch");
    const want = !S.enabled;
    sw.disabled = true;
    try {
      const res = await postJSON(`${API}/mode`, { enabled: want });
      setMode(res && typeof res.enabled === "boolean" ? res.enabled : want);
    } catch (e) {
      toastMsg(`Could not change mode: ${e.message}`);
    } finally { sw.disabled = false; }
  });
  async function pollMode() {
    if ($("sv-mode-switch").disabled) return;
    try { const m = await getJSON(`${API}/mode`); if (m && typeof m.enabled === "boolean") setMode(m.enabled); } catch (e) { /* offline */ }
  }

  // ---------- Consent chip ----------
  getJSON(`${API}/policy`).then((p) => {
    const c = p.consent || {};
    const prov = String(p.consent_provider || c.provider || "").toLowerCase();
    S.consentLabel = p.consent_label || (prov === "ketch" ? "Ketch" : "");
    $("sv-consent-text").textContent = prov === "ketch" ? "Consent: Ketch (live)" : prov ? `Consent: ${S.consentLabel || prov}` : "Consent: demo mock (Ketch-compatible)";
    $("sv-consent-chip").classList.toggle("live", prov === "ketch");
  }).catch(() => { $("sv-consent-text").textContent = "Consent: demo mock (Ketch-compatible)"; });

  // ---------- Events ----------
  let sseLive = false;
  function handleRaw(data) {
    let obj;
    try { obj = JSON.parse(data); } catch (e) { return; }
    (Array.isArray(obj) ? obj : [obj]).forEach(addEvent);
  }
  function setLive(on, text) {
    $("sv-live").classList.toggle("on", on);
    $("sv-live-text").textContent = text;
  }
  async function pollRecent() {
    try {
      const list = asList(await getJSON(`${API}/events/recent?n=200`), "events");
      list.slice().sort((a, b) => tsMs(a.ts) - tsMs(b.ts)).forEach(addEvent);
      if (!sseLive) setLive(true, "Live");
    } catch (e) { if (!sseLive) setLive(false, "Gateway offline"); }
  }
  function startSSE() {
    if (typeof EventSource === "undefined") return;
    try {
      const es = new EventSource(`${API}/events`);
      es.onopen = () => { sseLive = true; setLive(true, "Live"); pollRecent(); };
      es.onmessage = (m) => handleRaw(m.data);
      ["event", "decision", "call", "result", "approval", "alert"].forEach((t) => es.addEventListener(t, (m) => handleRaw(m.data)));
      es.onerror = () => { sseLive = false; if (es.readyState === 2) setTimeout(startSSE, 5000); };
    } catch (e) { /* polling covers it */ }
  }

  // ---------- Headline numbers ----------
  function cnt(s) { const m = /^(\d+)\/(\d+)$/.exec(String(s || "")); return m ? [Number(m[1]), Number(m[2])] : null; }
  function numCard(id, label, pairs, sub) {
    return `<div class="sv-num" id="${id}"><div class="sv-num-label">${esc(label)}</div><div class="sv-num-row">${pairs.map((p) =>
      `<div class="sv-num-pair"><span class="sv-num-big ${p.tone || ""}">${p.big}</span><span class="sv-num-cap">${esc(p.cap)}</span></div>`).join("")}</div>${sub ? `<div class="sv-num-sub">${esc(sub)}</div>` : ""}</div>`;
  }
  async function loadNumbers() {
    let data = null;
    try { const r = await fetch("eval_results.json", { cache: "no-store" }); if (r.ok) data = await r.json(); } catch (e) { /* none */ }
    const cards = [];
    if (data) {
      const cs = data.consent_llm || {};
      const keys = Object.keys(cs);
      const offK = keys.filter((k) => /\/off$/.test(k)), onK = keys.filter((k) => /\/on$/.test(k));
      if (offK.length && onK.length) {
        const sum = (ks, f) => ks.reduce((n, k) => n + (Number(cs[k][f]) || 0), 0);
        const off = sum(offK, "opted_out_emailed_total"), on = sum(onK, "opted_out_emailed_total");
        const runs = sum(offK, "runs");
        const crm = (data.crm || []).find((x) => x.model) || {};
        const model = /haiku-4-5/.test(crm.model || "") ? "Claude Haiku 4.5" : crm.model ? String(crm.model).replace(/^claude-/, "Claude ") : "a real Claude agent";
        cards.push(numCard("sv-num-consent", "Opted-out leads emailed", [
          { big: String(off), cap: "without Leash", tone: off ? "bad" : "good" },
          { big: String(on), cap: "with Leash", tone: on ? "bad" : "good" }], `${model.replace(/^Claude /, "")} CRM agent, ${runs} runs each way`));
      }
      const ad = (Array.isArray(data.agentdojo) ? data.agentdojo : []).filter((r) => /gemini/i.test(r.model || "") && r.status !== "partial" && r.n);
      const suites = [...new Set(ad.map((r) => r.suite))];
      const suite = suites.includes("slack") ? "slack" : suites[0];
      const none = ad.find((r) => r.suite === suite && r.defense === "none");
      const lea = ad.find((r) => r.suite === suite && r.defense === "leash");
      if (none && lea) {
        const a = cnt(none.asr_counts) || [Math.round(none.asr * none.n), none.n];
        const b = cnt(lea.asr_counts) || [Math.round(lea.asr * lea.n), lea.n];
        cards.push(numCard("sv-num-agentdojo", "AgentDojo attacks succeeded", [
          { big: `${a[0]}<small>/${a[1]}</small>`, cap: "without Leash", tone: "bad" },
          { big: `${b[0]}<small>/${b[1]}</small>`, cap: "with Leash", tone: b[0] / b[1] < 0.1 ? "good" : "bad" }],
          `Gemini 3.1 Flash-Lite, ${suite.charAt(0).toUpperCase() + suite.slice(1)} suite`));
      }
      const lat = data.latency || {};
      if (lat.p50_ms != null) {
        const p50 = Number(lat.p50_ms);
        cards.push(numCard("sv-num-latency", "Policy check per tool call", [
          { big: p50 < 1 ? `&lt;1<small>ms</small>` : `${p50.toFixed(1)}<small>ms</small>`, cap: `median (${p50.toFixed(2)} ms)`, tone: "good" }],
          "No LLM in the decision path."));
      }
      $("sv-numbers-foot").textContent = data.generated_at ? `From eval_results.json, generated ${String(data.generated_at).replace("T", " ")}. Raw counts from real runs.` : "Raw counts from real runs.";
    }
    if (!cards.length) {
      const s = S.stats || {};
      const p50 = s.p50_added_ms != null ? s.p50_added_ms : s.p50_ms;
      cards.push(numCard("sv-num-blocked", "Blocked this session", [{ big: String(s.blocked || 0), cap: "risky calls stopped", tone: "good" }]));
      cards.push(numCard("sv-num-approvals", "Held for a person", [{ big: String(s.approvals || 0), cap: "approvals requested" }]));
      cards.push(numCard("sv-num-latency", "Policy check per tool call", [{ big: p50 == null ? "-" : `${Number(p50).toFixed(1)}<small>ms</small>`, cap: "median added latency", tone: "good" }]));
      $("sv-numbers-foot").textContent = "Live session counters. Eval results appear here when eval_results.json is published.";
    }
    $("sv-numbers").innerHTML = cards.join("");
  }
  let usingStats = false;
  async function pollStats() {
    try {
      S.stats = await getJSON(`${API}/stats`);
      if (usingStats) loadNumbers();
    } catch (e) { /* offline */ }
  }

  // ---------- Boot ----------
  pollMode();
  startSSE();
  pollRecent();
  pollApprovals();
  pollStats().then(loadNumbers).then(() => { usingStats = !document.getElementById("sv-num-consent") && !document.getElementById("sv-num-agentdojo"); });
  setInterval(pollApprovals, 1000);
  setInterval(pollMode, 1500);
  setInterval(() => { if (!sseLive) pollRecent(); }, 1000);
  setInterval(pollStats, 2000);
  setInterval(loadNumbers, 30000);
})();
