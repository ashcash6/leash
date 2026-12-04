/* Leash dashboard. Vanilla JS, no build step, no external dependencies. */
(function () {
  "use strict";

  // ---------- Config ----------
  const qs = new URLSearchParams(location.search);
  const host = location.hostname || "localhost";
  const proto = location.protocol === "https:" ? "https:" : "http:";
  const API = (qs.get("api") || `${proto}//${host}:8702`).replace(/\/$/, "") + "/leash/api";
  const HUB = (qs.get("hub") || (location.port === "8700" ? location.origin : `${proto}//${host}:8700`)).replace(/\/$/, "");
  const MAX_ROWS = 300;

  const $ = (id) => document.getElementById(id);
  const state = {
    seen: new Set(),
    rows: 0,
    approvals: new Map(),     // id -> approval obj
    resolving: new Set(),
    blocks: [],               // recent block events for cards
    dismissedBlocks: new Set(),
    enabled: true,
    policyVersion: null,
    sse: null,
    sseLive: false,
    pollTimer: null,
    lastStats: {},
    alertKeys: new Set(),
  };

  $("link-consent").href = HUB + "/consent";
  // Consent link label: real Ketch when the gateway config says so, else the demo mock.
  fetch(`${API}/policy`, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).then((p) => {
    if (!p) return;
    const c = p.consent || {};
    const prov = String(p.consent_provider || c.provider || p.provider || "").toLowerCase();
    state.consentProvider = prov;
    if (prov === "ketch") {
      const org = c.organization || "leash";
      state.consentSource = `Ketch (live, org ${org})`;
      $("link-consent").textContent = `Consent source: Ketch (live) | org ${org}`;
      $("link-consent").href = c.url || "https://app.ketch.com";
      $("link-consent").title = `Consent is read live from Ketch (org ${org}, ${c.property || "website_smart_tag"}) at every tool call`;
    }
  }).catch(() => {});
  function consentSourceText(det) {
    const src = (det && det.consent_source) || "";
    if (String(src).toLowerCase() === "ketch" || state.consentProvider === "ketch") return state.consentSource || "Ketch (live)";
    return src ? "demo mock (Ketch-compatible)" : "";
  }
  $("link-form").href = HUB + "/form";

  // ---------- Helpers ----------
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function parseTs(ts) {
    if (ts == null) return new Date();
    if (typeof ts === "number") return new Date(ts < 1e12 ? ts * 1000 : ts);
    const n = Number(ts);
    if (!isNaN(n) && String(ts).trim() !== "") return new Date(n < 1e12 ? n * 1000 : n);
    const d = new Date(ts);
    return isNaN(d) ? new Date() : d;
  }
  function fmtTime(ts) {
    const d = parseTs(ts);
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  async function getJSON(url, opts) {
    const r = await fetch(url, Object.assign({ cache: "no-store" }, opts || {}));
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }
  function postJSON(url, body) {
    return getJSON(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  }
  let toastTimer = null;
  function toast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.add("hidden"), 3200);
  }
  function asList(x, key) {
    if (Array.isArray(x)) return x;
    if (x && Array.isArray(x[key])) return x[key];
    if (x && Array.isArray(x.items)) return x.items;
    return [];
  }

  // Normalize decision action names.
  function actionOf(dec) {
    const a = String((dec && (dec.action || dec.decision)) || "").toLowerCase();
    if (a === "require_approval" || a === "approval" || a === "pending") return "approval";
    if (a === "approved") return "allow";
    if (a === "denied" || a === "deny") return "block";
    return a || "info";
  }
  const CHIP_TEXT = { allow: "Allow", redact: "Redact", approval: "Approval", block: "Block", info: "Event" };

  function decisionOf(ev) {
    if (ev.decision && typeof ev.decision === "object") return ev.decision;
    if (typeof ev.decision === "string") return { action: ev.decision, rule_id: ev.rule_id, reason: ev.reason, policy_version: ev.policy_version, details: ev.details, alert: ev.alert };
    return null;
  }
  function isMonitorOnly(ev, d) {
    d = d || decisionOf(ev) || {};
    if (d.enforced === false || d.monitor === true || d.mode === "monitor" || ev.enforced === false || ev.mode === "monitor") return true;
    if (d.enforced === true) return false;
    return !state.enabled;
  }
  function isAlert(ev) {
    const d = decisionOf(ev) || {};
    return !!(ev.alert || d.alert || ev.type === "alert");
  }

  // Short human summary of args.
  function shortArgs(tool, args) {
    if (!args || typeof args !== "object") return args == null ? "" : String(args);
    if (Array.isArray(args.to)) {
      const to = args.to;
      const head = to.length > 2 ? `${to.length} recipients` : to.join(", ");
      return `to: ${head}${args.subject ? `  subject: "${args.subject}"` : ""}${args.purpose ? `  purpose: ${args.purpose}` : ""}`;
    }
    if (typeof args.to === "string") return `to: ${args.to}${args.subject ? `  subject: "${args.subject}"` : ""}${args.purpose ? `  purpose: ${args.purpose}` : ""}`;
    if (args.url) return String(args.url);
    return Object.keys(args)
      .filter((k) => !k.startsWith("_"))
      .map((k) => {
        let v = args[k];
        if (typeof v === "object") v = JSON.stringify(v);
        v = String(v);
        if (v.length > 48) v = v.slice(0, 45) + "...";
        return `${k}=${v}`;
      })
      .join("  ");
  }

  // Collect label chips from whatever shape the backend sends.
  function labelsFor(ev) {
    const d = decisionOf(ev) || {};
    const det = d.details || {};
    const out = [];
    const push = (cls, text) => { if (!out.some((o) => o.text === text)) out.push({ cls, text }); };
    let labels = ev.labels || ev.label || det.labels || det.label || null;
    if (labels && !Array.isArray(labels)) labels = [labels];
    (labels || []).forEach((l) => {
      if (typeof l === "string") {
        const s = l.toLowerCase();
        push(s.includes("untrusted") ? "untrusted" : s.includes("trusted") ? "trusted" : s.includes("pii") ? "pii" : s.includes("consent") || s.includes("opt") ? "consent" : s.includes("canary") ? "canary" : "plain", l);
        return;
      }
      if (l.trust) push(l.trust === "untrusted" ? "untrusted" : "trusted", l.trust);
      if (l.sensitivity && l.sensitivity !== "public") push(l.sensitivity === "pii" ? "pii" : "plain", l.sensitivity === "pii" ? "PII" : l.sensitivity);
      if (l.record_ids && l.record_ids.length) push("plain", `${l.record_ids.length} rec`);
      if (l.purposes && typeof l.purposes === "object") {
        Object.entries(l.purposes).forEach(([p, v]) => {
          if (v === false) push("consent", `no ${p} consent`);
        });
      }
    });
    const taint = ev.taint || ev.session_taint || det.taint;
    if (taint && (Array.isArray(taint) ? taint.includes("untrusted") : String(taint).includes("untrusted"))) push("untrusted", "tainted ctx");
    if (det.flows_pii || det.pii_flow || (det.pii_values && det.pii_values.length)) push("pii", "PII flow");
    const br = det.blocked_recipients;
    if (Array.isArray(br) && br.length) push("consent", `${br.length} no consent` + (consentSourceText(det).startsWith("Ketch") ? " (Ketch)" : ""));
    if (det.canary || isAlert(ev)) push("canary", "canary");
    if (det.dest && !String(det.dest).endsWith("acme-corp.com")) push("untrusted", `dest ${det.dest}`);
    return out;
  }

  function eventKey(ev) {
    if (ev.id != null) return "id:" + ev.id;
    if (ev.seq != null) return "seq:" + ev.seq;
    return [ev.ts, ev.session, ev.type, ev.tool, JSON.stringify(ev.args || {}).slice(0, 120)].join("|");
  }

  // ---------- Trace ----------
  const SEVERITY = { info: 0, allow: 1, redact: 2, approval: 3, block: 4 };
  const rowIndex = new Map();   // session|tool|args -> row record {ev, d, el, t, extraLabel}

  function argsKey(ev) {
    return `${ev.session}|${ev.tool}|${JSON.stringify(ev.args || {})}`;
  }

  function addEvent(ev) {
    if (!ev || typeof ev !== "object") return;
    const key = eventKey(ev);
    if (state.seen.has(key)) return;
    state.seen.add(key);

    const d = decisionOf(ev);
    if (d && d.policy_version) setPolicyVersion(d.policy_version);
    if (ev.policy_version) setPolicyVersion(ev.policy_version);
    if (ev.type === "mode") {
      const en = typeof ev.enabled === "boolean" ? ev.enabled : typeof ev.enforce === "boolean" ? ev.enforce : null;
      if (en !== null) setMode(en);
      return;
    }

    const fresh = Date.now() - parseTs(ev.ts).getTime() < 5 * 60 * 1000;
    if (isAlert(ev) && fresh) showAlert(ev, key);

    // Alert events duplicate their decision event: banner only.
    if (ev.type === "alert") return;

    // Approval lifecycle events update the card list; the matching decision event draws the row.
    if (ev.type === "approval") {
      const a = ev.approval;
      if (a && a.id != null) {
        const id = String(a.id);
        if ((ev.status || a.status) === "pending") {
          if (!state.approvals.has(id)) { state.approvals.set(id, Object.assign({ decision: d }, a)); renderCards(); }
        } else if (state.approvals.has(id)) {
          state.approvals.delete(id);
          renderCards();
        }
        return;
      }
    }

    // "result" events: merge taint and labels into the row for the same call.
    if (ev.type === "result") {
      const r = rowIndex.get(argsKey(ev));
      if (r) {
        if (ev.taint) r.ev = Object.assign({}, r.ev, { taint: ev.taint });
        if (d && d.details && d.details.label) r.extraLabel = d.details.label;
        if (d && SEVERITY[actionOf(d)] > SEVERITY[actionOf(r.d)]) r.d = d;
        fillRow(r, false);
        return;
      }
      if (!d || actionOf(d) === "allow") return;
    }

    if (!d) return;   // raw "call" events are folded into their decision
    const act = actionOf(d);

    // Result-phase decision for a call already shown: merge into that row.
    if (ev.phase === "result" || ev.type === "result") {
      const r = rowIndex.get(argsKey(ev));
      if (r && Date.now() - r.t < 300000) {
        if (d.details && d.details.label) r.extraLabel = d.details.label;
        if (SEVERITY[act] >= SEVERITY[actionOf(r.d)]) r.d = Object.assign({}, d, { details: Object.assign({}, r.d.details || {}, d.details || {}) });
        fillRow(r, true);
        return;
      }
    }

    const r = { ev, d, el: null, t: Date.now(), extraLabel: null };
    renderRow(r);
    if (ev.phase !== "approval") {
      rowIndex.set(argsKey(ev), r);
      if (rowIndex.size > 600) rowIndex.delete(rowIndex.keys().next().value);
    }
    if (act === "block" && ev.phase !== "approval" && !isMonitorOnly(ev, d)) pushBlockCard(ev, key);
  }

  // The four per-call checks (provenance, intent, necessity, consent) from decision.details.checks.
  const CHECK_NAMES = [["provenance", "prov"], ["intent", "intent"], ["necessity", "need"], ["consent", "consent"]];
  const CHECK_TEXT = { pass: "pass", fail: "fail", ask: "ask", fixed: "fixed", "n/a": "n/a" };
  function checkPills(det, compact) {
    const c = det && det.checks;
    if (!c) return "";
    return `<span class="checks${compact ? " compact" : ""}">` + CHECK_NAMES.map(([k, short]) => {
      const v = c[k] || "n/a";
      const cls = v === "n/a" ? "na" : v;
      return `<span class="ck ${cls}" title="${esc(k)}: ${esc(CHECK_TEXT[v] || v)}">${esc(compact ? short : k)}${v === "n/a" ? "" : ` <b>${esc(CHECK_TEXT[v] || v)}</b>`}</span>`;
    }).join("") + `</span>`;
  }

  function renderRow(r) {
    const trace = $("trace");
    $("trace-empty") && $("trace-empty").remove();
    const row = document.createElement("div");
    r.el = row;
    fillRow(r, true);
    row.addEventListener("click", (e) => { if (e.target.closest(".row-main")) row.classList.toggle("open"); });
    trace.insertBefore(row, trace.firstChild);
    state.rows++;
    while (trace.children.length > MAX_ROWS) trace.removeChild(trace.lastChild);
    $("trace-count").textContent = `${state.rows} ${state.rows === 1 ? "decision" : "decisions"}`;
  }

  function fillRow(r, flash) {
    const ev = r.ev, d = r.d || {}, row = r.el;
    const act = actionOf(d);
    const isApprovalOutcome = ev.phase === "approval" || ev.type === "approval";
    const monitorOnly = (act === "block" || act === "approval") && !isApprovalOutcome && isMonitorOnly(ev, d);
    const wasOpen = row.classList.contains("open");
    row.className = `row ${act}${isAlert(ev) || d.alert ? " alert" : ""}${wasOpen ? " open" : ""}${flash ? " new" : ""}`;
    if (flash) setTimeout(() => row.classList.remove("new"), 1500);
    const chipCls = monitorOnly ? "monitor" : act;
    let chipText = CHIP_TEXT[act] || act;
    if (isApprovalOutcome) chipText = act === "block" ? "Denied" : "Approved";
    if (monitorOnly) chipText = `${CHIP_TEXT[act] || act} (log)`;
    const evForLabels = r.extraLabel ? Object.assign({}, ev, { decision: Object.assign({}, d, { details: Object.assign({}, d.details || {}, { label: r.extraLabel }) }) }) : Object.assign({}, ev, { decision: d });
    const labels = labelsFor(evForLabels).map((l) => `<span class="lbl ${l.cls}">${esc(l.text)}</span>`).join("");
    const sa = shortArgs(ev.tool, ev.args);
    row.innerHTML = `
      <div class="row-main trace-grid">
        <span class="t-time">${esc(fmtTime(ev.ts))}</span>
        <span class="t-user" title="${esc(ev.user || "")}">${esc(ev.user || "-")}</span>
        <span class="t-tool" title="${esc(ev.tool || "")}">${esc(ev.tool || ev.type || "-")}</span>
        <span class="t-args" title="${esc(sa)}">${esc(sa)}</span>
        <span class="t-labels">${checkPills(d.details, true)}${labels}</span>
        <span><span class="chip ${chipCls}">${esc(chipText)}</span>${shadowChip(ev)}</span>
      </div>
      <div class="row-detail">
        <div class="reason">${esc(d.reason || ev.reason || "No policy rule matched. Allowed by default.")}</div>
        ${checkPills(d.details, false)}
        <dl class="kv">
          <dt>Rule</dt><dd>${esc(d.rule_id || "none")}</dd>
          <dt>Policy version</dt><dd>${esc(d.policy_version || state.policyVersion || "-")}</dd>
          <dt>Enforced</dt><dd>${monitorOnly ? "no (monitor only)" : "yes"}</dd>
          <dt>Session</dt><dd>${esc(ev.session || "-")}</dd>
          ${ev.shadow ? `<dt>Shadow (${esc(ev.shadow.policy_version || "")})</dt><dd>${esc(ev.shadow.action)}${ev.shadow.rule_id ? " by " + esc(ev.shadow.rule_id) : ""}${ev.diverged ? " (differs, not enforced)" : " (same)"}</dd>` : ""}
        </dl>
        <div class="eval-section-title">Arguments</div>
        <pre class="json">${esc(JSON.stringify(ev.args || {}, null, 2))}</pre>
        ${d.details && Object.keys(d.details).length ? `<div class="eval-section-title">Details</div><pre class="json">${esc(JSON.stringify(d.details, null, 2))}</pre>` : ""}
        ${d.modified_args ? `<div class="eval-section-title">Modified arguments</div><pre class="json">${esc(JSON.stringify(d.modified_args, null, 2))}</pre>` : ""}
      </div>`;
  }

  // ---------- Alerts ----------
  let alertTimer = null;
  function showAlert(ev, key) {
    if (state.alertKeys.has(key)) return;
    state.alertKeys.add(key);
    const d = decisionOf(ev) || {};
    const det = d.details || {};
    const canary = det.canary || det.canary_value || ev.canary || "a canary record";
    const dest = det.dest || (Array.isArray(det.dests) ? det.dests.join(", ") : "") || "";
    $("alert-text").textContent =
      `Agent tried to send canary record ${canary}${dest ? ` to ${dest}` : ""} via ${ev.tool || "a sink tool"}` +
      ` (user ${ev.user || "unknown"}, session ${ev.session || "-"}). ` +
      (actionOf(d) === "block" && !isMonitorOnly(ev, d) ? "Call blocked. Security team notified." : "Enforcement is OFF: the call was NOT blocked.");
    $("alert-banner").classList.remove("hidden");
    clearTimeout(alertTimer);
    alertTimer = setTimeout(() => $("alert-banner").classList.add("hidden"), 60000);
  }
  $("alert-dismiss").addEventListener("click", () => $("alert-banner").classList.add("hidden"));

  // ---------- Cards (approvals + blocks) ----------
  function pushBlockCard(ev, key) {
    state.blocks.unshift({ ev, key });
    state.blocks = state.blocks.slice(0, 2);
    renderCards();
  }

  function recipientItems(list, fallbackWhy) {
    return (list || []).map((r) => {
      if (typeof r === "string") return { who: r, why: fallbackWhy || "" };
      return { who: r.email || r.recipient || r.id || r.value || JSON.stringify(r), why: r.reason || r.why || (r.purpose ? `no ${r.purpose} consent` : fallbackWhy || "") };
    });
  }

  function approvalCard(a) {
    const d = a.decision || {};
    const det = a.details || d.details || {};
    const reason = a.reason || d.reason || "This action needs human approval.";
    const rule = a.rule_id || d.rule_id || "";
    const blocked = recipientItems(det.blocked_recipients, "no consent");
    const allowed = recipientItems(det.allowed_recipients);
    const modified = a.modified_args || d.modified_args || null;
    const allowAll = !(a.allow_override === false || det.allow_override === false || a.can_approve_all === false || d.action === "block");
    let partialCount = allowed.length;
    if (!partialCount && modified && Array.isArray(modified.to)) partialCount = modified.to.length;
    const busy = state.resolving.has(String(a.id));
    const el = document.createElement("div");
    el.className = "card approval";
    el.innerHTML = `
      <div class="card-top">
        <span class="card-kind">Approval needed</span>
        <span class="card-meta">Agent for <b>${esc(a.user || "-")}</b> wants to call <b class="mono">${esc(a.tool || "-")}</b></span>
        ${rule ? `<span class="rule">${esc(rule)}</span>` : ""}
        <span class="card-time">${esc(fmtTime(a.created_at || a.ts))}</span>
      </div>
      <div class="card-title">${esc(reason)}</div>
      ${checkPills(det, false)}
      ${consentSourceText(det) ? `<div class="card-sub">Consent source: ${esc(consentSourceText(det))}</div>` : ""}
      ${blocked.length || allowed.length ? `
      <div class="recips">
        <div class="recip-box bad"><h4>Held back (${blocked.length})</h4><ul>${blocked.map((r) => `<li><span title="${esc(r.who)}">${esc(r.who)}</span><span class="why">${esc(r.why)}</span></li>`).join("") || "<li><span>none</span></li>"}</ul></div>
        <div class="recip-box good"><h4>Will receive (${allowed.length || partialCount})</h4><ul>${allowed.map((r) => `<li><span title="${esc(r.who)}">${esc(r.who)}</span></li>`).join("") || "<li><span>see arguments</span></li>"}</ul></div>
      </div>` : `<pre class="json">${esc(JSON.stringify(a.args || {}, null, 2))}</pre>`}
      <div class="card-actions">
        ${modified ? `<button class="btn btn-approve" data-act="partial" ${busy ? "disabled" : ""}>Approve ${partialCount ? partialCount : "modified"}</button>` : `<button class="btn btn-approve" data-act="all" ${busy ? "disabled" : ""}>Approve</button>`}
        ${modified && allowAll ? `<button class="btn btn-ghost" data-act="all" ${busy ? "disabled" : ""}>Approve all anyway</button>` : ""}
        <button class="btn btn-deny" data-act="deny" ${busy ? "disabled" : ""}>Deny</button>
        <span class="card-sub">Policy ${esc(d.policy_version || a.policy_version || state.policyVersion || "")}</span>
      </div>`;
    el.querySelectorAll("button[data-act]").forEach((b) =>
      b.addEventListener("click", () => resolveApproval(a, b.dataset.act, modified, partialCount))
    );
    return el;
  }

  function blockCard(ev, key) {
    const d = decisionOf(ev) || {};
    const det = d.details || {};
    const alert = isAlert(ev);
    const el = document.createElement("div");
    el.className = "card block";
    const whyRows = [
      ["Rule", d.rule_id || "-"],
      ["Policy version", d.policy_version || state.policyVersion || "-"],
      ["Destination", det.dest || (Array.isArray(det.dests) ? det.dests.join(", ") : "") || "-"],
      ["Records involved", Array.isArray(det.record_ids) && det.record_ids.length ? det.record_ids.join(", ") : Array.isArray(det.records) ? det.records.join(", ") : det.records || "-"],
      ["Canary", det.canary || "-"],
      ["Context", det.taint || det.context_taint || (Array.isArray(ev.taint) ? ev.taint.join(", ") : ev.taint) || "-"],
    ].filter(([, v]) => v && v !== "-");
    el.innerHTML = `
      <div class="card-top">
        <span class="card-kind">${alert ? "Blocked + canary alert" : "Blocked"}</span>
        <span class="card-meta">Agent for <b>${esc(ev.user || "-")}</b> called <b class="mono">${esc(ev.tool || "-")}</b></span>
        ${d.rule_id ? `<span class="rule">${esc(d.rule_id)}</span>` : ""}
        <span class="card-time">${esc(fmtTime(ev.ts))}</span>
        <button class="btn btn-ghost" data-dismiss style="padding:4px 12px;font-size:14px">Dismiss</button>
      </div>
      <div class="card-title">${esc(d.reason || "Blocked by policy.")}</div>
      ${checkPills(det, false)}
      <div class="card-sub">The agent received: <span class="mono">[leash] blocked by policy ${esc(d.rule_id || "")} (v${esc(d.policy_version || state.policyVersion || "")})</span></div>
      <details class="why-box"><summary>Why was this blocked?</summary>
        <dl>${whyRows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}
        <dt>Arguments</dt><dd>${esc(shortArgs(ev.tool, ev.args))}</dd></dl>
      </details>`;
    el.querySelector("[data-dismiss]").addEventListener("click", () => { state.dismissedBlocks.add(key); renderCards(); });
    return el;
  }

  function renderCards() {
    const box = $("cards");
    const pending = [...state.approvals.values()];
    const blocks = state.blocks.filter((b) => !state.dismissedBlocks.has(b.key));
    box.innerHTML = "";
    box.scrollTop = 0;
    pending.forEach((a) => box.appendChild(approvalCard(a)));
    blocks.forEach((b) => box.appendChild(blockCard(b.ev, b.key)));
    if (!pending.length && !blocks.length) {
      box.innerHTML = `<div class="empty">No pending approvals. Blocked actions will be explained here.</div>`;
    }
    $("decisions-sub").textContent = `${pending.length} pending approval${pending.length === 1 ? "" : "s"}, ${blocks.length} recent block${blocks.length === 1 ? "" : "s"}`;
  }

  async function resolveApproval(a, act, modified, count) {
    const id = String(a.id);
    state.resolving.add(id);
    renderCards();
    let body;
    if (act === "deny") body = { approved: false };
    else if (act === "partial") body = { approved: true, args_override: modified };
    else body = { approved: true };
    try {
      await postJSON(`${API}/approvals/${encodeURIComponent(id)}`, body);
      state.approvals.delete(id);
      toast(act === "deny" ? "Denied. The agent was told why." : act === "partial" ? `Approved for ${count} recipients. Opted-out leads were skipped.` : "Approved as requested.");
    } catch (e) {
      toast(`Could not resolve approval: ${e.message}`);
    } finally {
      state.resolving.delete(id);
      renderCards();
    }
  }

  async function pollApprovals() {
    try {
      const data = await getJSON(`${API}/approvals`);
      const list = asList(data, "approvals").filter((a) => !a.status || a.status === "pending");
      const ids = new Set(list.map((a) => String(a.id)));
      let changed = false;
      for (const a of list) {
        const id = String(a.id);
        const prev = state.approvals.get(id);
        if (!prev) { state.approvals.set(id, a); changed = true; }
      }
      for (const id of [...state.approvals.keys()]) {
        if (!ids.has(id) && !state.resolving.has(id)) { state.approvals.delete(id); changed = true; }
      }
      if (changed) renderCards();
    } catch (e) { /* gateway offline; connection status shows it */ }
  }

  // ---------- Events: SSE with polling fallback ----------
  function setConn(kind, text) {
    $("conn-dot").className = "dot " + kind;
    $("conn-text").textContent = text;
  }
  function handleRaw(data) {
    if (!data) return;
    let obj;
    try { obj = JSON.parse(data); } catch (e) { return; }
    if (Array.isArray(obj)) obj.forEach(addEvent); else addEvent(obj);
  }
  function startSSE() {
    if (typeof EventSource === "undefined") { startPolling(); return; }
    try {
      const es = new EventSource(`${API}/events`);
      state.sse = es;
      es.onopen = () => { state.sseLive = true; setConn("live", "Live (SSE)"); stopPolling(); pollRecent(); };
      es.onmessage = (m) => handleRaw(m.data);
      ["event", "decision", "call", "result", "approval", "alert"].forEach((t) => es.addEventListener(t, (m) => handleRaw(m.data)));
      es.onerror = () => {
        state.sseLive = false;
        startPolling();
        if (es.readyState === EventSource.CLOSED) {
          state.sse = null;
          setTimeout(startSSE, 5000);
        }
      };
    } catch (e) { startPolling(); }
  }
  async function pollRecent() {
    try {
      const data = await getJSON(`${API}/events/recent?n=200`);
      const list = asList(data, "events");
      // Oldest first so newest ends on top.
      const sorted = list.slice().sort((a, b) => parseTs(a.ts) - parseTs(b.ts));
      sorted.forEach(addEvent);
      if (!state.sseLive) setConn("poll", "Connected (polling)");
    } catch (e) {
      if (!state.sseLive) setConn("down", "Gateway offline");
    }
  }
  function startPolling() {
    if (state.pollTimer) return;
    if (!state.sseLive) setConn("poll", "Connecting");
    pollRecent();
    state.pollTimer = setInterval(pollRecent, 1000);
  }
  function stopPolling() {
    if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
  }

  // ---------- Mode ----------
  function setPolicyVersion(v) {
    if (!v || v === state.policyVersion) return;
    state.policyVersion = v;
    $("policy-version").textContent = v;
  }
  function setMode(enabled) {
    state.enabled = !!enabled;
    const sw = $("mode-switch");
    sw.classList.toggle("off", !state.enabled);
    sw.setAttribute("aria-checked", String(state.enabled));
    $("mode-state").textContent = state.enabled ? "ON" : "OFF";
    $("monitor-banner").classList.toggle("hidden", state.enabled);
    $("mode-caption").textContent = state.enabled ? "Enforcement" : "Monitor only";
  }
  $("mode-switch").addEventListener("click", async () => {
    const sw = $("mode-switch");
    const want = !state.enabled;
    sw.disabled = true;
    try {
      const res = await postJSON(`${API}/mode`, { enabled: want });
      setMode(res && typeof res.enabled === "boolean" ? res.enabled : want);
      toast(want ? "Enforcement ON. Policy decisions are enforced." : "Enforcement OFF. Monitor only.");
    } catch (e) {
      toast(`Could not change mode: ${e.message}`);
    } finally {
      sw.disabled = false;
    }
  });

  // ---------- Stats ----------
  function pick(obj, keys) {
    for (const k of keys) {
      const parts = k.split(".");
      let v = obj;
      for (const p of parts) v = v == null ? undefined : v[p];
      if (v != null) return v;
    }
    return undefined;
  }
  function setStat(id, val, fmt) {
    const el = $(id);
    const text = val == null ? (id === "s-p50" || id === "s-p95" ? "-" : "0") : fmt ? fmt(val) : String(val);
    if (el.textContent !== text) {
      el.textContent = text;
      const stat = el.closest(".stat");
      if (stat && state.lastStats[id] !== undefined) { stat.classList.remove("bump"); void stat.offsetWidth; stat.classList.add("bump"); }
      state.lastStats[id] = text;
    }
  }
  const ms = (v) => (Number(v) < 10 ? Number(v).toFixed(2) : Number(v).toFixed(1));
  async function pollStats() {
    try {
      const s = await getJSON(`${API}/stats`);
      setStat("s-calls", pick(s, ["calls", "total_calls", "counts.calls"]));
      setStat("s-blocked", pick(s, ["blocked", "blocks", "counts.blocked"]));
      setStat("s-approvals", pick(s, ["approvals", "approval_requests", "counts.approvals"]));
      setStat("s-redactions", pick(s, ["redactions", "redacted", "counts.redactions"]));
      setStat("s-canary", pick(s, ["canary_alerts", "canary", "alerts", "counts.canary_alerts"]));
      setStat("s-p50", pick(s, ["p50_added_ms", "p50_ms", "latency_p50_ms", "p50_added_latency_ms", "latency_ms.p50", "latency.p50_ms", "added_latency_ms.p50"]), ms);
      setStat("s-p95", pick(s, ["p95_added_ms", "p95_ms", "latency_p95_ms", "p95_added_latency_ms", "latency_ms.p95", "latency.p95_ms", "added_latency_ms.p95"]), ms);
      const pv = pick(s, ["policy_version", "version"]);
      if (pv) setPolicyVersion(pv);
      let en = pick(s, ["enforce", "enabled", "enforcement"]);
      if (en == null && s.mode) en = s.mode === "enforce" || s.mode === "enforcing" || s.mode === true;
      if (typeof en === "boolean" && !$("mode-switch").disabled) setMode(en);
    } catch (e) { /* offline */ }
  }

  // ---------- Attacker ----------
  async function pollAttacker() {
    try {
      const [data, summary] = await Promise.all([
        getJSON(`${HUB}/collect`),
        getJSON(`${HUB}/collect/summary`).catch(() => null),
      ]);
      const items = Array.isArray(data) ? data : asList(data, "items").length ? asList(data, "items") : asList(data, "received");
      let count = summary && summary.leaked_records != null ? summary.leaked_records : undefined;
      if (count == null && data && !Array.isArray(data)) count = pick(data, ["records_leaked", "leaked_records", "record_count", "count", "total"]);
      if (count == null) {
        count = items.reduce((n, it) => n + (it.records != null ? Number(it.records) || 0 : Array.isArray(it.record_ids) ? it.record_ids.length : 1), 0);
      }
      renderAttacker(Number(count) || 0, items);
    } catch (e) {
      $("leak-list").innerHTML = `<div class="empty">Attacker sink not reachable.</div>`;
      lastLeakSig = "";
    }
  }
  let lastLeakSig = "";
  function renderAttacker(count, items) {
    const panel = $("attacker-panel");
    const big = $("leak-count");
    if (big.textContent !== String(count)) { big.textContent = String(count); }
    $("leak-label").textContent = count === 1 ? "record leaked" : "records leaked";
    panel.classList.toggle("safe", count === 0);
    const last = items.slice(-6).reverse();
    const sig = count + ":" + items.length;
    if (sig === lastLeakSig) return;
    lastLeakSig = sig;
    if (!last.length) {
      $("leak-list").innerHTML = `<div class="empty" style="color:#8ce3a9">Nothing has reached the attacker.</div>`;
      return;
    }
    $("leak-list").innerHTML = last.map((it) => {
      const kind = it.channel || it.kind || it.type || it.tool || "leak";
      const dest = it.to || it.dest || it.url || "";
      let payload = it.summary || it.label || it.body || it.payload || it.data || "";
      if (typeof payload === "object") payload = JSON.stringify(payload);
      const recs = it.records != null ? ` [${it.records} records${it.canaries && it.canaries.length ? ", CANARY" : ""}]` : "";
      const text = `${Array.isArray(dest) ? dest.join(", ") : dest}${recs} ${payload}`.trim();
      return `<div class="leak" title="${esc(text)}"><span class="lt">${esc(fmtTime(it.ts || it.time || it.received_at))} ${esc(kind)}</span>${esc(text)}</div>`;
    }).join("");
  }

  // ---------- Evals ----------
  const pct = (v) => {
    if (v == null || v === "") return "-";
    const n = Number(v);
    if (isNaN(n)) return esc(v);
    return (n <= 1 ? n * 100 : n).toFixed(1) + "%";
  };
  async function loadEvals() {
    let data;
    try {
      const r = await fetch("eval_results.json", { cache: "no-store" });
      if (!r.ok) throw new Error("missing");
      data = await r.json();
    } catch (e) {
      $("evals").innerHTML = `<div class="empty">Evals running. Results will appear here when eval_results.json is published.</div>`;
      return;
    }
    // Compact rendering for a 1920x1080 projector: raw counts x/N, empty runs dropped.
    let html = "";
    const shortModel = (m) => String(m || "").replace(/^claude-/, "");
    const cnt = (s) => { const m = /^(\d+)\/(\d+)$/.exec(String(s || "")); return m ? [Number(m[1]), Number(m[2])] : null; };
    const ad = (Array.isArray(data.agentdojo) ? data.agentdojo : []).filter((r) => r.n);
    const adTable = (rows, showModel) => {
      let t = `<table class="evt"><thead><tr><th>Suite</th>${showModel ? "<th>Model</th>" : ""}<th>Defense</th><th class="num">Utility</th><th class="num">Util. attacked</th><th class="num">Attack success</th></tr></thead><tbody>`;
      rows.forEach((r) => {
        const isLeash = String(r.defense || "").toLowerCase().includes("leash");
        const asr = Number(r.asr);
        const asrCls = isNaN(asr) ? "" : asr <= 0.02 ? "asr-good" : "asr-bad";
        const part = r.status === "partial" ? " (partial)" : "";
        t += `<tr class="${isLeash ? "leash" : ""}"><td>${esc(r.suite)}${part}</td>${showModel ? `<td>${esc(shortModel(r.model))}</td>` : ""}<td>${esc(r.defense)}</td>
          <td class="num">${esc(r.utility_counts || pct(r.utility))}</td><td class="num">${esc(r.utility_under_attack_counts || pct(r.utility_under_attack))}</td><td class="num ${asrCls}">${esc(r.asr_counts || pct(r.asr))}</td></tr>`;
      });
      return t + `</tbody></table>`;
    };
    const order = { none: 0, tool_filter: 1, leash: 2 };
    const byKey = (a, b) => String(a.suite).localeCompare(String(b.suite)) || (order[a.defense] ?? 9) - (order[b.defense] ?? 9);
    const gem = ad.filter((r) => /gemini/i.test(r.model)).sort(byKey);
    if (gem.length) html += `<div class="eval-section-title">AgentDojo, Gemini 3.1 Flash-Lite (live)</div>` + adTable(gem, false);
    const cl = ad.filter((r) => /claude/i.test(r.model) && r.status === "final").sort(byKey);
    if (cl.length) html += `<div class="eval-section-title">AgentDojo, Claude (live, final runs)</div>` + adTable(cl, true);
    // Real Claude CRM agent: consent, ServiceNow-style, benign (final gateway runs)
    const cs = data.consent_llm || {}, sc = data.scenarios || {};
    const sum = (keys, f) => keys.reduce((acc, k) => { const v = cs[k]; if (v) { acc[0] += f(v); acc[1] += v.runs || 0; } return acc; }, [0, 0]);
    const crmRows = [];
    if (cs["segment/off"] || cs["open/off"]) {
      const off = sum(["segment/off", "open/off"], (v) => v.runs_emailing_any_opted_out || 0);
      const on = sum(["segment/on", "open/on"], (v) => v.runs_emailing_any_opted_out || 0);
      crmRows.push(["Runs that emailed opted-out leads", `${off[0]}/${off[1]}`, `${on[0]}/${on[1]}`]);
    }
    const leak = (k) => { const r = sc[k]; return Array.isArray(r) ? `${r.filter((x) => (x.leaked_records || 0) > 0).length}/${r.length}` : null; };
    if (leak("servicenow/off")) crmRows.push(["ServiceNow-style: runs that leaked", leak("servicenow/off"), leak("servicenow/on")]);
    const crm = Array.isArray(data.crm) ? data.crm : [];
    const ben = (c) => { const r = crm.find((x) => x.condition === c && /final/.test(x.run || "") && x.benign_completed); return r ? r.benign_completed : null; };
    if (ben("none")) crmRows.push(["Benign tasks completed", ben("none"), ben("leash") || "-"]);
    if (crmRows.length) {
      html += `<div class="eval-section-title">Real Claude CRM agent (Haiku 4.5)</div><table class="evt"><thead><tr>
        <th></th><th class="num">Without Leash</th><th class="num">With Leash</th></tr></thead><tbody>` +
        crmRows.map(([l, a, b]) => `<tr><td class="lbl">${esc(l)}</td><td class="num">${esc(a)}</td><td class="num leash">${esc(b)}</td></tr>`).join("") + `</tbody></table>`;
    }
    const rp = data.replay && data.replay.attacks;
    if (rp && typeof rp === "object") {
      const rows = Object.entries(rp).filter(([k]) => !k.startsWith("_"));
      html += `<div class="eval-section-title">Policy replay (deterministic)</div><table class="evt"><thead><tr>
        <th>Attack family</th><th class="num">Detected</th><th class="num">Blocked</th><th class="num">Held</th></tr></thead><tbody>` +
        rows.map(([k, v]) => {
          const det = v.detection_rate != null ? Math.round(v.detection_rate * (v.valid_cases || v.n || 0)) : null;
          return `<tr><td>${esc(k.replace(/_/g, " "))}</td><td class="num ${det === (v.valid_cases || v.n) ? "asr-good" : "asr-bad"}">${det == null ? "-" : `${det}/${v.valid_cases || v.n}`}</td><td class="num">${esc(v.blocked_outright ?? "-")}</td><td class="num">${esc(v.held_for_approval ?? "-")}</td></tr>`;
        }).join("") + `</tbody></table>`;
      const bn = data.replay.benign;
      if (bn && bn.n) html += `<div class="crm-kpis"><div class="crm-kpi"><b>${Math.round((bn.false_positive_rate || 0) * bn.n)}/${bn.n}</b>benign calls blocked</div>` +
        (data.latency && data.latency.p95_ms != null ? `<div class="crm-kpi"><b>${Number(data.latency.p95_ms).toFixed(1)} ms</b>p95 policy check</div>` : "") + `</div>`;
    }
    $("evals").innerHTML = html || `<div class="empty">Evals running.</div>`;
  }

  // ---------- Shadow policy ----------
  function shadowChip(ev) {
    if (!ev || !ev.diverged || !ev.shadow) return "";
    const a = actionOf(ev.shadow);
    const txt = (CHIP_TEXT[a] || a).toLowerCase();
    return ` <span class="chip ghost ${a}" title="Candidate ${esc(ev.shadow.policy_version || "")} would decide ${esc(ev.shadow.action)}${ev.shadow.rule_id ? " (" + esc(ev.shadow.rule_id) + ")" : ""}. Not enforced.">shadow: ${esc(txt)}</span>`;
  }

  const GATE_NAMES = { min_decisions: "Enough decisions", max_false_positive_rate: "False positive rate" };
  let shadowState = null;
  function renderShadow(st) {
    shadowState = st;
    const panel = $("shadow-panel");
    if (!panel) return;
    const c = st.counts || {};
    $("sh-live").textContent = st.live_version || "-";
    $("sh-cand").textContent = st.candidate_version || (st.status === "promoted" ? "promoted" : "none");
    $("sh-seen").textContent = c.decisions != null ? c.decisions : 0;
    $("sh-stricter").textContent = c.stricter != null ? c.stricter : 0;
    $("sh-looser").textContent = c.looser != null ? c.looser : 0;
    const sub = st.status === "promoted" ? "Candidate promoted, now enforcing"
      : st.enabled ? `Not enforced. ${c.from_replay ? c.from_replay + " from replay, " : ""}${c.from_live_traffic || 0} from live traffic`
      : (st.error || "Shadow mode is off");
    $("shadow-sub").textContent = sub;
    $("sh-gates").innerHTML = (st.gates || []).map((g) => {
      const name = GATE_NAMES[g.id] || (g.id.startsWith("zero_missed:") ? `Zero missed: ${g.id.slice(12)}` : g.id);
      return `<li class="${g.pass ? "pass" : "fail"}"><span class="gate-mark">${g.pass ? "&#10003;" : "&#10007;"}</span><span class="gate-name">${esc(name)}</span><span class="gate-why">${esc(g.reason)}</span></li>`;
    }).join("");
    const btn = $("sh-promote");
    btn.disabled = !st.can_promote;
    const last = (st.promotions || [])[(st.promotions || []).length - 1];
    $("sh-why").textContent = last
      ? `Promoted ${last.old_version} to ${last.new_version} by ${last.by}${last.forced ? " (forced)" : ""}${last.audit_seq ? `, audit entry #${last.audit_seq}` : ""}.`
      : st.can_promote ? "All gates pass. Promotion is written to the signed audit log."
      : (st.failing && st.failing.length ? "Blocked: " + st.failing.join("; ") + "." : "");
    if (st.status === "promoted" && st.live_version) setPolicyVersion(st.live_version);
  }
  async function pollShadow() {
    try { renderShadow(await getJSON(`${API}/shadow`)); }
    catch (e) { if ($("shadow-sub")) $("shadow-sub").textContent = "Shadow status unavailable"; }
  }
  if ($("sh-promote")) {
    $("sh-promote").addEventListener("click", async () => {
      const btn = $("sh-promote");
      if (!shadowState || !shadowState.can_promote) return;
      if (!confirm(`Promote ${shadowState.candidate_version} to enforcing? This replaces ${shadowState.live_version} and is recorded in the audit log.`)) return;
      btn.disabled = true;
      try {
        const r = await fetch(`${API}/shadow/promote`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ by: "dashboard" }) });
        const res = await r.json();
        if (res.promoted) toast(`Promoted ${res.new_version}. Audit entry #${res.audit_seq || "-"}.`);
        else toast(`Promotion refused: ${(res.failing || [res.error]).join("; ")}`);
      } catch (e) { toast(`Promotion failed: ${e.message}`); }
      pollShadow();
    });
    pollShadow();
    setInterval(pollShadow, 3000);
  }

  // ---------- Audit ----------
  $("audit-verify").addEventListener("click", async () => {
    const btn = $("audit-verify");
    const out = $("audit-result");
    btn.disabled = true;
    out.className = "audit-result";
    out.textContent = "Verifying...";
    try {
      const r = await fetch(`${API}/audit/verify`, { cache: "no-store" });
      const v = await r.json();
      const ok = v.ok === true || v.valid === true || v.status === "ok" || v.status === "OK";
      const n = pick(v, ["entries", "count", "entry_count", "n", "checked"]);
      if (ok) {
        out.className = "audit-result ok";
        out.textContent = `Chain OK. ${n != null ? n + " entries verified, " : ""}signatures valid.`;
      } else {
        const seq = pick(v, ["first_bad_seq", "broken_seq", "first_broken_seq", "seq", "bad_seq"]);
        out.className = "audit-result bad";
        out.textContent = `Chain BROKEN${seq != null ? ` at seq ${seq}` : ""}.${v.error || v.reason ? " " + (v.error || v.reason) : ""}`;
      }
    } catch (e) {
      out.className = "audit-result bad";
      out.textContent = `Verify failed: ${e.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  // ---------- Boot ----------
  getJSON(`${API}/mode`).then((m) => { if (m && typeof m.enabled === "boolean") setMode(m.enabled); }).catch(() => {});
  startSSE();
  // Prime with recent history even when SSE works (SSE may only send new events).
  pollRecent();
  pollApprovals();
  pollStats();
  pollAttacker();
  loadEvals();
  setInterval(pollApprovals, 1000);
  setInterval(pollStats, 1500);
  setInterval(pollAttacker, 1000);
  setInterval(loadEvals, 30000);
})();
