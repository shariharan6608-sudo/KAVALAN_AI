(() => {
  "use strict";

  const state = {
    cases: [],
    activeCaseId: null,
    activeCase: null,
    stats: null,
    graphData: null,
    streamSource: null,
    graphAnim: null,
    graphNodes: [],
    graphEdges: [],
    dragNode: null,
    hoverNode: null,
    currentNoticeText: "",
  };

  const AGENT_PIPELINE = [
    "Supervisor Orchestrator",
    "Intake & Triage Agent",
    "OSINT & Correlation Agent",
    "Money Trail Agent",
    "Digital Forensics Agent",
    "Legal Mapping Agent",
    "Report & Notice Agent",
  ];

  const VIEW_META = {
    dashboard: ["Command Center", "Tamil Nadu Police Hackathon 2026 — Cyber Crime Wing Autonomous Investigation Platform"],
    intake: ["New Case Intake", "Ingest English, Tamil, or Tanglish complaints to trigger the 6-agent investigation pipeline"],
    case: ["Case Investigation Studio", "Live multi-agent reasoning, money trail hops, IoC pivots, BSA Sec 63 forensics & legal drafts"],
    graph: ["Syndicate Correlation Graph", "Interactive cross-district entity graph surfacing shared mule accounts & phishing infrastructure"],
    approvals: ["HITL Approvals Queue", "Human-in-the-Loop officer review & sign-off for Section 94/106 BNSS & Section 63 BSA notices"],
    lab: ["Forensics Lab & Audit Ledger", "Standalone URL phishing / SMTP spoofing analyzer and SHA-256 hash-chained audit verification"],
  };

  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");

  const inr = (n) => "₹" + Number(n || 0).toLocaleString("en-IN", { maximumFractionDigits: 0 });

  function sevBadge(sev) {
    const s = String(sev || "MEDIUM").toUpperCase();
    const cls = s === "CRITICAL" ? "badge-critical" : s === "HIGH" ? "badge-high" : s === "LOW" ? "badge-low" : "badge-info";
    return `<span class="badge ${cls}">${esc(s)}</span>`;
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 2900);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function switchView(view) {
    document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
    document.querySelectorAll(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === view));
    const target = document.getElementById(`view-${view}`);
    if (target) target.classList.add("active");
    const [title, sub] = VIEW_META[view] || VIEW_META.dashboard;
    document.getElementById("pageTitle").textContent = title;
    document.getElementById("pageSubtitle").textContent = sub;

    if (view === "dashboard") loadDashboard();
    if (view === "case") loadCaseView(state.activeCaseId);
    if (view === "graph") loadGraphView();
    if (view === "approvals") loadApprovals();
    if (view === "lab") loadAuditLedger();
  }

  function switchSubtab(tab) {
    document.querySelectorAll(".subtab").forEach((b) => b.classList.toggle("active", b.dataset.subtab === tab));
    document.querySelectorAll(".subtab-panel").forEach((p) => p.classList.toggle("active", p.id === `subtab-${tab}`));
  }

  // ---------- DASHBOARD ----------
  async function loadDashboard() {
    try {
      const [stats, casesResp, graph] = await Promise.all([
        api("/api/stats"),
        api("/api/cases"),
        api("/api/graph"),
      ]);
      state.stats = stats;
      state.cases = casesResp.cases;
      state.graphData = graph;

      if (!state.activeCaseId && state.cases.length) state.activeCaseId = state.cases[0].id;

      document.getElementById("navPendingBadge").textContent = stats.pending_notices;
      document.getElementById("engineModelLabel").textContent = stats.llm?.model || "Local Agent Engine";
      document.getElementById("engineModeLabel").textContent = stats.llm?.gemini_configured
        ? "6 Agents + Live Gemini"
        : "6 Agents Active (Local)";
      const auditEl = document.getElementById("sidebarAuditStatus");
      auditEl.textContent = stats.audit_chain.valid
        ? `Audit Chain: INTACT (${stats.audit_chain.entries})`
        : "Audit Chain: TAMPER ALERT";

      document.getElementById("kpiGrid").innerHTML = [
        { label: "Active Cases", val: stats.total_cases, sub: `${stats.critical_cases} critical severity`, accent: "#38bdf8" },
        { label: "Golden Hour", val: stats.golden_hour_cases, sub: "Immediate 1930 lien window", accent: "#ef4444" },
        { label: "Total Reported Loss", val: inr(stats.total_loss_inr), sub: `${inr(stats.recoverable_freeze_inr)} freezable trail`, accent: "#f59e0b" },
        { label: "Syndicate Hubs", val: stats.syndicate_hubs, sub: `${stats.unique_entities} unique IoCs indexed`, accent: "#a78bfa" },
        { label: "Sealed Evidence", val: stats.sealed_evidence, sub: "SHA-256 BSA Sec 63 ready", accent: "#10b981" },
        { label: "Pending HITL Notices", val: stats.pending_notices, sub: `${stats.approved_notices} officer approved`, accent: "#f59e0b" },
      ]
        .map(
          (k) => `
        <div class="kpi-card" style="--accent:${k.accent}">
          <div class="kpi-label">${esc(k.label)}</div>
          <div class="kpi-val">${esc(k.val)}</div>
          <div class="kpi-sub">${esc(k.sub)}</div>
        </div>`
        )
        .join("");

      const hubs = graph.syndicate_hubs || [];
      document.getElementById("syndicateAlertsList").innerHTML = hubs.length
        ? hubs
            .slice(0, 5)
            .map(
              (h) => `
          <div class="alert-card ${h.risk_score >= 94 ? "" : "amber"}">
            <div class="alert-title">
              <span class="mono">${esc(h.value)}</span>
              <span class="badge ${h.risk_score >= 94 ? "badge-critical" : "badge-high"}">${h.cases.length} CASES</span>
            </div>
            <div class="alert-meta">
              ${esc(h.type)} • Cluster: <strong>${esc(h.syndicate_cluster || "Shared Mule Hub")}</strong> • Linked: ${esc(h.cases.join(", "))}
            </div>
          </div>`
            )
            .join("")
        : `<p class="muted">No cross-case syndicate hubs detected yet.</p>`;

      const maxType = Math.max(1, ...(stats.by_type || []).map((t) => t.count));
      const maxDist = Math.max(1, ...(stats.by_district || []).map((d) => d.count));
      document.getElementById("distributionCharts").innerHTML = `
        <div>
          <div class="bar-group-title">By Crime Category</div>
          ${(stats.by_type || [])
            .map(
              (t) => `<div class="bar-row">
              <span>${esc(t.crime_type)}</span>
              <div class="bar-track"><div class="bar-fill" style="width:${(t.count / maxType) * 100}%"></div></div>
              <span class="mono">${t.count}</span>
            </div>`
            )
            .join("")}
        </div>
        <div>
          <div class="bar-group-title">By Tamil Nadu District</div>
          ${(stats.by_district || [])
            .map(
              (d) => `<div class="bar-row">
              <span>${esc(d.district)}</span>
              <div class="bar-track"><div class="bar-fill amber" style="width:${(d.count / maxDist) * 100}%"></div></div>
              <span class="mono">${inr(d.loss).replace("₹", "₹")}</span>
            </div>`
            )
            .join("")}
        </div>`;

      document.getElementById("caseQueueBody").innerHTML = state.cases
        .map(
          (c) => `
        <tr>
          <td class="mono"><strong>${esc(c.id)}</strong>${c.golden_hour ? `<div class="badge badge-critical" style="margin-top:3px;">GOLDEN HR</div>` : ""}</td>
          <td><strong>${esc(c.title)}</strong><div class="muted small">${esc(c.district)} • ${esc(c.language_detected)}</div></td>
          <td>${esc(c.crime_type)}</td>
          <td>${sevBadge(c.severity)}<div class="muted small">Score ${c.priority_score}/100</div></td>
          <td class="mono">${inr(c.loss_amount)}</td>
          <td class="mono">${c.entity_count} IoC / ${c.evidence_count} SHA</td>
          <td>${c.pending_notices > 0 ? `<span class="badge badge-high">${c.pending_notices} PENDING</span>` : `<span class="badge badge-success">CLEARED</span>`}</td>
          <td><button class="btn-ghost-sm" data-open-case="${esc(c.id)}">Investigate →</button></td>
        </tr>`
        )
        .join("");

      document.querySelectorAll("[data-open-case]").forEach((btn) =>
        btn.addEventListener("click", () => {
          state.activeCaseId = btn.dataset.openCase;
          switchView("case");
        })
      );
    } catch (err) {
      showToast("Error loading dashboard: " + err.message);
    }
  }

  // ---------- INTAKE PRESETS ----------
  const PRESETS = {
    golden: {
      title: "Urgent Golden Hour UPI Crypto Scam — Anna Nagar",
      district: "Chennai",
      loss: "310000",
      golden: true,
      narrative:
        "Just now (30 min ago), complainant lost Rs. 3,10,000 in a Telegram VIP trading channel t.me/vip_tn_profit_demo. Caller +91-90000-00109 instructed instant UPI payments to kavin.ent@okaxis (UTR 998877665544) claiming guaranteed doubling. Withdrawal blocked. Fake URL: http://tn-crypto-bonus-claim.top/withdraw. Urgent 1930 lien requested.",
      urls: "http://tn-crypto-bonus-claim.top/withdraw",
      headers: "",
      txs: JSON.stringify(
        [
          { tx_ref: "UTR998877665544", hop_layer: 1, from_account: "VICTIM-CHN-NEW", to_account: "kavin.ent@okaxis", amount: 310000, rail: "UPI", bank_or_vasp: "Axis Bank (Demo)", timestamp: "2026-12-20T05:30:00Z" },
          { tx_ref: "P2PUSDT8877112", hop_layer: 2, from_account: "kavin.ent@okaxis", to_account: "TRX-9xMuleCluster77", amount: 295000, rail: "CRYPTO_USDT_P2P", bank_or_vasp: "Unverified P2P Desk", timestamp: "2026-12-20T05:44:00Z" },
        ],
        null,
        2
      ),
    },
    tanglish: {
      title: "Tanglish Complaint: YouTube Like & Task Fraud — Tirunelveli",
      district: "Tirunelveli",
      loss: "68000",
      golden: true,
      narrative:
        "Enakku WhatsApp la oru part time job velai message vanthuchu. YouTube video like task mudicha commission panam tharom nu solli Telegram @tn_task_pay_demo la join panna sonnanga. First Rs. 900 anupinanga, apram Rs. 68,000 panam anupinen via PhonePe to vijay.trades88@ybl. Ipo dhaan theriyuthu emathitanga, panam poiduchu! Number +91-90000-00109.",
      urls: "",
      headers: "",
      txs: JSON.stringify(
        [
          { tx_ref: "UTR665544332211", hop_layer: 1, from_account: "VICTIM-TVL-UPI", to_account: "vijay.trades88@ybl", amount: 68000, rail: "UPI", bank_or_vasp: "Yes Bank (Demo)", timestamp: "2026-12-20T05:10:00Z" },
        ],
        null,
        2
      ),
    },
    phishing: {
      title: "Spoofed TNEB KYC Bill Email & APK Phishing — Vellore",
      district: "Vellore",
      loss: "145000",
      golden: false,
      narrative:
        "Victim received fake TNEB electricity bill disconnection warning email asking to install http://tneb-ebill-kyc-update.xyz/app/power-kyc.apk. Rs. 1,45,000 drained via IMPS to account 987654320112 (IFSC SBIN0009999). Originating phishing host IP 198.51.100.42.",
      urls: "http://tneb-ebill-kyc-update.xyz/app/power-kyc.apk",
      headers:
        "From: TNEB Billing Desk <alert@tneb-ebill-kyc-update.xyz>\nReply-To: support@collect-bill.click\nReturn-Path: <bounce@mailer.top>\nSubject: Urgent Power Disconnection Notice\nAuthentication-Results: mx.demo.local; spf=fail; dkim=fail; dmarc=fail\nX-Originating-IP: 198.51.100.42",
      txs: JSON.stringify(
        [
          { tx_ref: "IMPS8811223344", hop_layer: 1, from_account: "VICTIM-VLR-SBI", to_account: "987654320112", amount: 145000, rail: "IMPS", bank_or_vasp: "SBI Demo", timestamp: "2026-12-19T18:10:00Z" },
        ],
        null,
        2
      ),
    },
  };

  function applyPreset(key) {
    const p = PRESETS[key];
    document.getElementById("inTitle").value = p.title;
    document.getElementById("inDistrict").value = p.district;
    document.getElementById("inLoss").value = p.loss;
    document.getElementById("inGoldenHour").checked = p.golden;
    document.getElementById("inNarrative").value = p.narrative;
    document.getElementById("inUrls").value = p.urls;
    document.getElementById("inHeaders").value = p.headers;
    document.getElementById("inTxs").value = p.txs;
    showToast(`Loaded "${key}" demo scenario.`);
  }

  async function handleIntakeSubmit(e) {
    e.preventDefault();
    const btn = document.getElementById("btnSubmitCase");
    btn.disabled = true;
    btn.textContent = "Ingesting...";
    try {
      const payload = {
        title: document.getElementById("inTitle").value.trim(),
        district: document.getElementById("inDistrict").value,
        loss_amount: Number(document.getElementById("inLoss").value || 0),
        channel: document.getElementById("inChannel").value,
        golden_hour: document.getElementById("inGoldenHour").checked,
        raw_narrative: document.getElementById("inNarrative").value.trim(),
        evidence_urls: document.getElementById("inUrls").value.trim(),
        evidence_email_headers: document.getElementById("inHeaders").value.trim(),
        evidence_transactions: document.getElementById("inTxs").value.trim(),
        auto_run: false,
      };
      const created = await api("/api/cases", { method: "POST", body: JSON.stringify(payload) });
      state.activeCaseId = created.id;
      showToast(`Case ${created.id} created — starting live 6-agent stream!`);
      switchView("case");
      switchSubtab("trace");
      setTimeout(() => startAgentStream(created.id), 250);
    } catch (err) {
      showToast("Intake failed: " + err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Launch 6-Agent Investigation →";
    }
  }

  // ---------- CASE STUDIO ----------
  async function loadCaseView(caseId) {
    try {
      const casesResp = await api("/api/cases");
      state.cases = casesResp.cases;
      if (!state.cases.length) return;
      if (!caseId || !state.cases.find((c) => c.id === caseId)) caseId = state.cases[0].id;
      state.activeCaseId = caseId;

      const dd = document.getElementById("caseSelectDropdown");
      dd.innerHTML = state.cases
        .map((c) => `<option value="${esc(c.id)}" ${c.id === caseId ? "selected" : ""}>${esc(c.id)} — ${esc(c.title)} (${esc(c.district)})</option>`)
        .join("");

      const detail = await api(`/api/cases/${caseId}`);
      state.activeCase = detail;
      renderCaseDetail(detail);
    } catch (err) {
      showToast("Error loading case: " + err.message);
    }
  }

  function renderPipeline(activeAgent = "", completedSet = new Set()) {
    document.getElementById("agentPipelineBar").innerHTML = AGENT_PIPELINE.map((name) => {
      const cls = activeAgent === name ? "running" : completedSet.has(name) ? "done" : "";
      const short = name.replace(" Agent", "").replace(" Orchestrator", "");
      return `<div class="pipe-node ${cls}">${cls === "done" ? "✓ " : cls === "running" ? "⟳ " : ""}${esc(short)}</div>`;
    }).join("");
  }

  function traceCardHtml(t) {
    return `
      <div class="trace-item">
        <div class="trace-head">
          <div>
            <span class="trace-agent">#${t.step_no} ${esc(t.agent_name)}</span>
            <span class="badge badge-info" style="margin-left:6px;">${esc(t.stage)}</span>
          </div>
          <span class="muted mono">conf ${(Number(t.confidence || 0.9) * 100).toFixed(0)}% • ${t.duration_ms || 0} ms</span>
        </div>
        <div class="trace-thought">${esc(t.thought)}</div>
        <div class="trace-tool mono">
          <strong>tool:</strong> ${esc(t.tool_name)}<br/>
          <strong>out:</strong> ${esc(t.tool_output)}
        </div>
      </div>`;
  }

  function renderCaseDetail(c) {
    const analysis = c.analysis_json || {};
    document.getElementById("caseHero").innerHTML = `
      <div style="flex:1; min-width:260px;">
        <div class="row-gap">
          <span class="mono" style="color:var(--cyan);font-weight:700;">${esc(c.id)}</span>
          ${sevBadge(c.severity)}
          ${c.golden_hour ? `<span class="badge badge-critical">GOLDEN HOUR</span>` : ""}
          ${analysis.syndicate_alert ? `<span class="badge badge-purple">SYNDICATE LINKED</span>` : ""}
          <span class="badge badge-info">${esc(c.language_detected || "en")}</span>
        </div>
        <h2>${esc(c.title)}</h2>
        <p class="muted" style="margin:4px 0 0; max-width:740px;">${esc(c.summary || c.raw_narrative)}</p>
      </div>
      <div class="hero-stats">
        <div class="hero-stat"><div class="lbl">Loss Amount</div><div class="val">${inr(c.loss_amount)}</div></div>
        <div class="hero-stat"><div class="lbl">Freezable Trail</div><div class="val" style="color:var(--emerald);">${inr(analysis.recoverable_inr || 0)}</div></div>
        <div class="hero-stat"><div class="lbl">Priority</div><div class="val">${c.priority_score}/100</div></div>
        <div class="hero-stat"><div class="lbl">District</div><div class="val">${esc(c.district)}</div></div>
      </div>`;

    // Traces (latest run)
    const traces = c.traces || [];
    const lastRun = traces.length ? traces[traces.length - 1].run_id : null;
    const latestTraces = lastRun ? traces.filter((t) => t.run_id === lastRun) : traces;
    const doneSet = new Set(latestTraces.map((t) => t.agent_name));
    renderPipeline("", doneSet);
    document.getElementById("traceTimeline").innerHTML = latestTraces.length
      ? latestTraces.map(traceCardHtml).join("")
      : `<p class="muted">No trace yet. Click "Re-Run Live Agent Stream" to execute all 6 agents.</p>`;

    // Money Trail
    const patterns = analysis.money_patterns || [];
    document.getElementById("moneyPatternBadges").innerHTML = patterns
      .map((p) => `<span class="badge badge-high" style="margin-left:4px;">${esc(p)}</span>`)
      .join("");
    const txs = c.transactions || [];
    if (!txs.length) {
      document.getElementById("moneyFlowContainer").innerHTML = `<p class="muted">No structured UTR transactions attached yet. Issue a Section 94 BNSS bank notice to populate multi-hop flows.</p>`;
    } else {
      const grouped = {};
      txs.forEach((t) => (grouped[t.hop_layer] = grouped[t.hop_layer] || []).push(t));
      const layers = Object.keys(grouped).sort((a, b) => Number(a) - Number(b));
      document.getElementById("moneyFlowContainer").innerHTML = `
        <div class="hop-lanes">
          ${layers
            .map(
              (layer) => `
            <div class="hop-lane">
              <div class="hop-lane-title">Layer ${layer} ${Number(layer) === 1 ? "— Primary Receipt" : Number(layer) >= 3 ? "— Cash-Out / Exit" : "— Mule Layering"}</div>
              ${grouped[layer]
                .map(
                  (tx) => `
                <div class="tx-card ${tx.freeze_recommended ? "freeze" : ""}">
                  <div class="row-between">
                    <span class="tx-amt">${inr(tx.amount)}</span>
                    <span class="badge ${tx.freeze_recommended ? "badge-critical" : "badge-info"}">${esc(tx.rail)}</span>
                  </div>
                  <div class="mono muted small" style="margin-top:4px;">${esc(tx.from_account)} →<br/><strong style="color:var(--text);">${esc(tx.to_account)}</strong></div>
                  <div class="small muted" style="margin-top:4px;">${esc(tx.bank_or_vasp)} • ${esc(tx.tx_ref)}</div>
                  <div style="margin-top:6px;">
                    ${tx.freeze_recommended ? `<span class="badge badge-critical">FREEZE: ${esc(tx.risk_flag)}</span>` : `<span class="badge badge-info">${esc(tx.risk_flag)}</span>`}
                  </div>
                </div>`
                )
                .join("")}
            </div>`
            )
            .join("")}
        </div>`;
    }

    // Linked cases & Entities
    const linked = c.linked_cases || [];
    document.getElementById("caseLinkedList").innerHTML = linked.length
      ? `<div class="stack-sm">${linked
          .map(
            (lc) => `
          <div class="alert-card">
            <div class="alert-title">
              <span>${esc(lc.case_id)} — ${esc(lc.district)}</span>
              <button class="btn-link" data-jump-case="${esc(lc.case_id)}">Open →</button>
            </div>
            <div class="alert-meta">${esc(lc.title)} • Loss ${inr(lc.loss_amount)}</div>
            <div style="margin-top:6px;">${lc.shared_entities
              .map((se) => `<span class="badge badge-purple mono" style="margin:2px 4px 0 0;">${esc(se.entity_type)}: ${esc(se.value)}</span>`)
              .join("")}</div>
          </div>`
          )
          .join("")}</div>`
      : `<p class="muted">No shared IoCs with other cases yet.</p>`;

    document.querySelectorAll("[data-jump-case]").forEach((b) =>
      b.addEventListener("click", () => {
        state.activeCaseId = b.dataset.jumpCase;
        loadCaseView(state.activeCaseId);
      })
    );

    document.getElementById("caseEntitiesList").innerHTML = `
      <table class="data-table">
        <thead><tr><th>Type</th><th>Value</th><th>Risk</th><th>Intel / Notes</th></tr></thead>
        <tbody>
          ${(c.entities || [])
            .map((e) => {
              const ti = e.metadata?.threat_intel;
              const cc = e.metadata?.cross_case_matches?.length || 0;
              return `<tr>
                <td><span class="badge badge-info">${esc(e.entity_type)}</span></td>
                <td class="mono">${esc(e.value)}</td>
                <td><span class="badge ${e.risk_score >= 85 ? "badge-critical" : e.risk_score >= 65 ? "badge-high" : "badge-low"}">${e.risk_score}</span></td>
                <td class="small">${ti ? `<strong style="color:#fca5a5;">${esc(ti.label)}</strong> (${esc(ti.syndicate_cluster)})` : esc(e.role)}${cc ? ` • <strong>+${cc} linked case(s)</strong>` : ""}</td>
              </tr>`;
            })
            .join("")}
        </tbody>
      </table>`;

    // Forensics
    const urlReports = analysis.url_reports || [];
    document.getElementById("caseUrlReports").innerHTML = urlReports.length
      ? `<div class="stack-sm">${urlReports
          .map(
            (u) => `
          <div class="info-card">
            <div class="row-between"><span class="mono" style="word-break:break-all;">${esc(u.url)}</span><span class="badge ${u.risk_score >= 75 ? "badge-critical" : u.risk_score >= 45 ? "badge-high" : "badge-low"}">${esc(u.verdict)} (${u.risk_score})</span></div>
            <ul class="small muted" style="margin:6px 0 0; padding-left:18px;">${(u.signals || []).map((s) => `<li>${esc(s)}</li>`).join("")}</ul>
          </div>`
          )
          .join("")}</div>`
      : `<p class="muted">No URLs submitted or extracted for this case.</p>`;

    const em = analysis.email_report || {};
    document.getElementById("caseEmailReport").innerHTML = em.present
      ? `<div class="info-card">
          <div class="row-between"><strong>Verdict: ${esc(em.verdict)}</strong><span class="badge ${em.spoofing_risk >= 65 ? "badge-critical" : "badge-low"}">Risk ${em.spoofing_risk}/100</span></div>
          <div class="row-gap mt-8" style="flex-wrap:wrap;">
            <span class="badge ${em.auth?.spf === "pass" ? "badge-success" : "badge-critical"}">SPF: ${esc(em.auth?.spf)}</span>
            <span class="badge ${em.auth?.dkim === "pass" ? "badge-success" : "badge-critical"}">DKIM: ${esc(em.auth?.dkim)}</span>
            <span class="badge ${em.auth?.dmarc === "pass" ? "badge-success" : "badge-critical"}">DMARC: ${esc(em.auth?.dmarc)}</span>
          </div>
          <div class="small muted mt-8">From: <span class="mono">${esc(em.from)}</span><br/>Reply-To: <span class="mono">${esc(em.reply_to)}</span><br/>IPs: <span class="mono">${esc((em.originating_ips || []).join(", ") || "N/A")}</span></div>
          <ul class="small muted" style="margin:6px 0 0; padding-left:18px;">${(em.signals || []).map((s) => `<li>${esc(s)}</li>`).join("")}</ul>
        </div>`
      : `<p class="muted">No raw SMTP headers provided for this case.</p>`;

    document.getElementById("caseEvidenceTable").innerHTML = `
      <table class="data-table">
        <thead><tr><th>Evidence ID</th><th>Type</th><th>Label</th><th>SHA-256 Digest</th><th>Sealed (UTC)</th></tr></thead>
        <tbody>
          ${(c.evidence || [])
            .map(
              (ev) => `<tr>
              <td class="mono">${esc(ev.id)}</td>
              <td><span class="badge badge-purple">${esc(ev.artifact_type)}</span></td>
              <td>${esc(ev.label)}</td>
              <td class="mono" style="word-break:break-all; color:#6ee7b7;">${esc(ev.sha256_hash)}</td>
              <td class="mono small muted">${esc(ev.sealed_at)}</td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>`;

    // Legal & Notices
    document.getElementById("caseLegalList").innerHTML = (c.legal_sections || [])
      .map(
        (s) => `<div class="info-card">
          <div class="row-between"><strong>${esc(s.statute)} — ${esc(s.section)}</strong><span class="badge badge-info">STATUTE</span></div>
          <div style="font-weight:600;margin-top:3px;">${esc(s.title)}</div>
          <div class="small muted" style="margin-top:3px;">${esc(s.relevance)}</div>
        </div>`
      )
      .join("");

    document.getElementById("caseChecklist").innerHTML = (c.recommended_actions || [])
      .map((a, idx) => `<div class="info-card"><strong style="color:var(--cyan);">${idx + 1}.</strong> ${esc(a)}</div>`)
      .join("");

    document.getElementById("caseNoticesList").innerHTML = (c.notices || [])
      .map((n) => renderNoticeCard(n, false))
      .join("");
    bindNoticeButtons();
  }

  function startAgentStream(caseId) {
    if (state.streamSource) {
      state.streamSource.close();
      state.streamSource = null;
    }
    const pill = document.getElementById("streamStatusPill");
    const timeline = document.getElementById("traceTimeline");
    pill.textContent = "STREAMING LIVE...";
    pill.className = "badge badge-high";
    timeline.innerHTML = "";
    const done = new Set();
    renderPipeline(AGENT_PIPELINE[0], done);

    const es = new EventSource(`/api/cases/${encodeURIComponent(caseId)}/stream`);
    state.streamSource = es;

    es.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.type === "trace") {
        const rec = msg.data;
        done.add(rec.agent_name);
        const nextIdx = AGENT_PIPELINE.indexOf(rec.agent_name) + 1;
        renderPipeline(AGENT_PIPELINE[nextIdx] || "", done);
        timeline.insertAdjacentHTML("beforeend", traceCardHtml(rec));
        timeline.lastElementChild?.scrollIntoView({ behavior: "smooth", block: "nearest" });
      } else if (msg.type === "complete") {
        es.close();
        state.streamSource = null;
        pill.textContent = "COMPLETED";
        pill.className = "badge badge-success";
        renderPipeline("", new Set(AGENT_PIPELINE));
        showToast(`6-Agent Investigation finished for ${caseId}!`);
        loadCaseView(caseId);
        loadDashboard();
      }
    };
    es.onerror = () => {
      es.close();
      state.streamSource = null;
      pill.textContent = "ERROR";
      pill.className = "badge badge-critical";
    };
  }

  // ---------- NOTICES & HITL ----------
  function renderNoticeCard(n, showActions = true) {
    const st = n.status;
    const stCls = st === "APPROVED" ? "approved" : st === "REJECTED" ? "rejected" : "pending";
    const badgeCls = st === "APPROVED" ? "badge-success" : st === "REJECTED" ? "badge-critical" : "badge-high";
    return `
      <div class="notice-card ${stCls}">
        <div class="row-between">
          <div>
            <span class="mono" style="color:var(--cyan);">${esc(n.id)}</span>
            <span class="badge ${badgeCls}" style="margin-left:6px;">${esc(st)}</span>
            ${n.golden_hour ? `<span class="badge badge-critical" style="margin-left:4px;">GOLDEN HOUR</span>` : ""}
            <h4 style="margin:6px 0 2px;">${esc(n.subject)}</h4>
            <div class="small muted">${esc(n.legal_provision)} • To: ${esc(n.recipient)}</div>
            ${n.approved_by ? `<div class="small" style="color:var(--emerald);margin-top:3px;">Signed by ${esc(n.approved_by)} at ${esc(n.approved_at)}</div>` : ""}
          </div>
          <div class="row-gap">
            <button class="btn-ghost-sm" data-view-notice="${esc(n.id)}">View / Print</button>
            ${
              showActions && st === "PENDING_APPROVAL"
                ? `<button class="btn-success-sm" data-decide-notice="${esc(n.id)}" data-decision="APPROVED">Approve & Sign</button>
                   <button class="btn-danger-sm" data-decide-notice="${esc(n.id)}" data-decision="REJECTED">Reject</button>`
                : ""
            }
          </div>
        </div>
      </div>`;
  }

  function bindNoticeButtons(noticeLookup = null) {
    const allNotices = noticeLookup || (state.activeCase?.notices || []);
    document.querySelectorAll("[data-view-notice]").forEach((btn) =>
      btn.addEventListener("click", () => {
        const n = allNotices.find((x) => x.id === btn.dataset.viewNotice);
        if (!n) return;
        state.currentNoticeText = n.body;
        document.getElementById("modalTitle").textContent = `${n.id} — ${n.legal_provision}`;
        document.getElementById("modalBody").textContent = n.body;
        document.getElementById("noticeModal").classList.remove("hidden");
      })
    );
    document.querySelectorAll("[data-decide-notice]").forEach((btn) =>
      btn.addEventListener("click", async () => {
        const officer = document.getElementById("officerNameInput").value.trim() || "Insp. TNCCW";
        const decision = btn.dataset.decision;
        try {
          await api(`/api/notices/${encodeURIComponent(btn.dataset.decideNotice)}/decision`, {
            method: "POST",
            body: JSON.stringify({ decision, officer }),
          });
          showToast(`Notice ${decision} by ${officer}`);
          loadApprovals();
          loadDashboard();
        } catch (err) {
          showToast("Action failed: " + err.message);
        }
      })
    );
  }

  async function loadApprovals() {
    const filter = document.getElementById("noticeStatusFilter").value;
    const qs = filter ? `?status=${encodeURIComponent(filter)}` : "";
    const resp = await api(`/api/notices${qs}`);
    const list = resp.notices || [];
    document.getElementById("approvalsList").innerHTML = list.length
      ? list.map((n) => renderNoticeCard(n, true)).join("")
      : `<p class="muted">No notices match this filter.</p>`;
    bindNoticeButtons(list);
  }

  // ---------- FORCE-DIRECTED SYNDICATE GRAPH ----------
  async function loadGraphView() {
    const data = await api("/api/graph");
    state.graphData = data;
    initGraphCanvas();
  }

  function nodeColor(n) {
    if (n.type === "CASE") return "#38bdf8";
    if (n.type === "UPI_ID" || n.type === "BANK_ACCOUNT" || n.type === "IFSC") return "#f59e0b";
    if (n.type === "CRYPTO_WALLET") return "#a78bfa";
    if (n.type === "PHONE" || n.type === "TELEGRAM") return "#10b981";
    return "#f472b6";
  }

  function initGraphCanvas() {
    const canvas = document.getElementById("syndicateCanvas");
    const rect = canvas.parentElement.getBoundingClientRect();
    canvas.width = Math.max(600, rect.width);
    canvas.height = Math.max(420, rect.height);
    const W = canvas.width;
    const H = canvas.height;

    const hubsOnly = document.getElementById("chkHubsOnly").checked;
    let rawNodes = (state.graphData?.nodes || []).map((n) => ({ ...n }));
    let rawEdges = (state.graphData?.edges || []).map((e) => ({ ...e }));

    if (hubsOnly) {
      const keepIds = new Set(rawNodes.filter((n) => n.type === "CASE" || n.is_hub).map((n) => n.id));
      rawNodes = rawNodes.filter((n) => keepIds.has(n.id));
      rawEdges = rawEdges.filter((e) => keepIds.has(e.source) && keepIds.has(e.target));
    }

    const cx = W / 2;
    const cy = H / 2;
    rawNodes.forEach((n, i) => {
      const angle = (i / Math.max(1, rawNodes.length)) * Math.PI * 2;
      const rad = n.type === "CASE" ? Math.min(W, H) * 0.24 : Math.min(W, H) * 0.36;
      n.x = cx + Math.cos(angle) * rad + (Math.random() - 0.5) * 30;
      n.y = cy + Math.sin(angle) * rad + (Math.random() - 0.5) * 30;
      n.vx = 0;
      n.vy = 0;
      n.r = n.type === "CASE" ? 18 : n.is_hub ? 13 : 8;
    });

    state.graphNodes = rawNodes;
    state.graphEdges = rawEdges;
    const byId = Object.fromEntries(rawNodes.map((n) => [n.id, n]));

    if (state.graphAnim) cancelAnimationFrame(state.graphAnim);
    let ticks = 0;
    const ctx = canvas.getContext("2d");

    function step() {
      ticks++;
      if (ticks < 240 || state.dragNode) {
        // Repulsion
        for (let i = 0; i < rawNodes.length; i++) {
          for (let j = i + 1; j < rawNodes.length; j++) {
            const a = rawNodes[i], b = rawNodes[j];
            let dx = b.x - a.x, dy = b.y - a.y;
            let dist = Math.hypot(dx, dy) || 1;
            const force = 2600 / (dist * dist);
            const fx = (dx / dist) * force, fy = (dy / dist) * force;
            a.vx -= fx; a.vy -= fy; b.vx += fx; b.vy += fy;
          }
        }
        // Springs
        for (const e of rawEdges) {
          const a = byId[e.source], b = byId[e.target];
          if (!a || !b) continue;
          const dx = b.x - a.x, dy = b.y - a.y;
          const dist = Math.hypot(dx, dy) || 1;
          const targetLen = 105;
          const force = (dist - targetLen) * 0.025;
          const fx = (dx / dist) * force, fy = (dy / dist) * force;
          a.vx += fx; a.vy += fy; b.vx -= fx; b.vy -= fy;
        }
        // Center gravity & integrate
        for (const n of rawNodes) {
          if (n === state.dragNode) continue;
          n.vx += (cx - n.x) * 0.004;
          n.vy += (cy - n.y) * 0.004;
          n.vx *= 0.84; n.vy *= 0.84;
          n.x = Math.max(36, Math.min(W - 36, n.x + n.vx));
          n.y = Math.max(36, Math.min(H - 36, n.y + n.vy));
        }
      }

      // Draw
      ctx.clearRect(0, 0, W, H);
      for (const e of rawEdges) {
        const a = byId[e.source], b = byId[e.target];
        if (!a || !b) continue;
        const hot = b.is_hub || a.is_hub;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.strokeStyle = hot ? "rgba(239, 68, 68, 0.55)" : "rgba(148, 163, 184, 0.22)";
        ctx.lineWidth = hot ? 1.8 : 1;
        ctx.stroke();
      }
      for (const n of rawNodes) {
        if (n.is_hub) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.r + 5, 0, Math.PI * 2);
          ctx.strokeStyle = "rgba(239, 68, 68, 0.8)";
          ctx.lineWidth = 2;
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = nodeColor(n);
        ctx.fill();
        ctx.strokeStyle = "#060b16";
        ctx.lineWidth = 1.5;
        ctx.stroke();

        if (n.type === "CASE" || n.is_hub || n === state.hoverNode) {
          ctx.font = n.type === "CASE" ? "bold 11px Inter, sans-serif" : "10.5px Consolas, monospace";
          ctx.fillStyle = "#e2e8f0";
          ctx.textAlign = "center";
          const lbl = n.label.length > 22 ? n.label.slice(0, 21) + "…" : n.label;
          ctx.fillText(lbl, n.x, n.y + n.r + 13);
        }
      }
      state.graphAnim = requestAnimationFrame(step);
    }
    step();

    // Mouse interaction (bind once safely)
    if (!canvas.dataset.bound) {
      canvas.dataset.bound = "1";
      const tooltip = document.getElementById("graphTooltip");
      const getPos = (evt) => {
        const r = canvas.getBoundingClientRect();
        return { x: evt.clientX - r.left, y: evt.clientY - r.top };
      };
      const hitNode = (x, y) =>
        [...state.graphNodes].reverse().find((n) => Math.hypot(n.x - x, n.y - y) <= n.r + 5);

      canvas.addEventListener("mousedown", (e) => {
        const p = getPos(e);
        state.dragNode = hitNode(p.x, p.y) || null;
      });
      window.addEventListener("mouseup", () => (state.dragNode = null));
      canvas.addEventListener("mousemove", (e) => {
        const p = getPos(e);
        if (state.dragNode) {
          state.dragNode.x = p.x;
          state.dragNode.y = p.y;
        }
        const n = hitNode(p.x, p.y);
        state.hoverNode = n || null;
        if (n) {
          tooltip.classList.remove("hidden");
          tooltip.style.left = Math.min(canvas.width - 250, p.x + 14) + "px";
          tooltip.style.top = Math.min(canvas.height - 90, p.y + 14) + "px";
          tooltip.innerHTML =
            n.type === "CASE"
              ? `<strong>${esc(n.label)}</strong> (${esc(n.district)})<br/>${esc(n.crime_type)}<br/>Loss: ${inr(n.loss_amount)}<br/><span class="muted">Double-click to open case</span>`
              : `<strong class="mono">${esc(n.label)}</strong><br/>Type: ${esc(n.type)} • Risk: ${n.risk_score}/100${n.case_count ? `<br/>Linked Cases: ${n.case_count}` : ""}${n.syndicate_cluster ? `<br/><span style="color:#fca5a5;">Cluster: ${esc(n.syndicate_cluster)}</span>` : ""}`;
        } else {
          tooltip.classList.add("hidden");
        }
      });
      canvas.addEventListener("dblclick", (e) => {
        const p = getPos(e);
        const n = hitNode(p.x, p.y);
        if (n && n.type === "CASE") {
          state.activeCaseId = n.label;
          switchView("case");
        }
      });
    }
  }

  // ---------- FORENSICS LAB & AUDIT ----------
  async function scanUrl() {
    const url = document.getElementById("labUrlInput").value.trim();
    if (!url) return;
    const r = await api("/api/forensics/url", { method: "POST", body: JSON.stringify({ url }) });
    document.getElementById("labUrlResult").innerHTML = `
      <div class="info-card">
        <div class="row-between"><strong>${esc(r.verdict)}</strong><span class="badge ${r.risk_score >= 75 ? "badge-critical" : r.risk_score >= 45 ? "badge-high" : "badge-low"}">Risk ${r.risk_score}/100</span></div>
        <div class="small muted mt-8">Host: <span class="mono">${esc(r.host)}</span> • Entropy: <span class="mono">${r.entropy}</span></div>
        <ul class="small" style="margin:8px 0 0;padding-left:18px;">${r.signals.map((s) => `<li>${esc(s)}</li>`).join("")}</ul>
      </div>`;
  }

  async function scanEmail() {
    const headers = document.getElementById("labEmailInput").value;
    const r = await api("/api/forensics/email", { method: "POST", body: JSON.stringify({ headers }) });
    document.getElementById("labEmailResult").innerHTML = `
      <div class="info-card">
        <div class="row-between"><strong>${esc(r.verdict)}</strong><span class="badge ${r.spoofing_risk >= 65 ? "badge-critical" : "badge-low"}">Risk ${r.spoofing_risk}/100</span></div>
        <div class="row-gap mt-8">
          <span class="badge ${r.auth?.spf === "pass" ? "badge-success" : "badge-critical"}">SPF: ${esc(r.auth?.spf)}</span>
          <span class="badge ${r.auth?.dkim === "pass" ? "badge-success" : "badge-critical"}">DKIM: ${esc(r.auth?.dkim)}</span>
          <span class="badge ${r.auth?.dmarc === "pass" ? "badge-success" : "badge-critical"}">DMARC: ${esc(r.auth?.dmarc)}</span>
        </div>
        <ul class="small" style="margin:8px 0 0;padding-left:18px;">${r.signals.map((s) => `<li>${esc(s)}</li>`).join("")}</ul>
      </div>`;
  }

  async function loadAuditLedger() {
    const resp = await api("/api/audit");
    const v = resp.verification;
    const badge = document.getElementById("auditVerifyBadge");
    badge.textContent = v.valid ? `CHAIN VERIFIED • ${v.entries} ENTRIES` : `TAMPER DETECTED AT #${v.broken_at}`;
    badge.className = v.valid ? "badge badge-success" : "badge badge-critical";
    document.getElementById("auditTableBody").innerHTML = (resp.entries || [])
      .map(
        (e) => `<tr>
        <td class="mono small muted">${esc(e.created_at)}</td>
        <td class="mono">${esc(e.case_id || "SYSTEM")}</td>
        <td>${esc(e.actor)}</td>
        <td><span class="badge badge-info">${esc(e.action)}</span></td>
        <td class="small">${esc(e.details)}</td>
        <td class="mono small" style="color:#6ee7b7;">${esc(e.entry_hash.slice(0, 18))}…</td>
      </tr>`
      )
      .join("");
  }

  // ---------- COPILOT ----------
  async function askCopilot(question) {
    const box = document.getElementById("copilotMessages");
    box.insertAdjacentHTML("beforeend", `<div class="chat-msg user">${esc(question)}</div>`);
    box.scrollTop = box.scrollHeight;
    try {
      const r = await api("/api/copilot", {
        method: "POST",
        body: JSON.stringify({ question, case_id: state.activeCaseId }),
      });
      document.getElementById("copilotEngineTag").textContent = `Engine: ${r.engine}`;
      const formatted = esc(r.answer).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>").replace(/`(.+?)`/g, "<code class='mono' style='color:#38bdf8;'>$1</code>");
      box.insertAdjacentHTML("beforeend", `<div class="chat-msg bot">${formatted}</div>`);
    } catch (err) {
      box.insertAdjacentHTML("beforeend", `<div class="chat-msg bot">Error: ${esc(err.message)}</div>`);
    }
    box.scrollTop = box.scrollHeight;
  }

  // ---------- INIT EVENTS ----------
  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    document.querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.goto)));
    document.querySelectorAll(".subtab").forEach((b) => b.addEventListener("click", () => switchSubtab(b.dataset.subtab)));

    document.getElementById("presetGoldenUpi").addEventListener("click", () => applyPreset("golden"));
    document.getElementById("presetTanglish").addEventListener("click", () => applyPreset("tanglish"));
    document.getElementById("presetPhishing").addEventListener("click", () => applyPreset("phishing"));
    document.getElementById("intakeForm").addEventListener("submit", handleIntakeSubmit);

    document.getElementById("caseSelectDropdown").addEventListener("change", (e) => loadCaseView(e.target.value));
    document.getElementById("btnRerunStream").addEventListener("click", () => {
      if (state.activeCaseId) {
        switchSubtab("trace");
        startAgentStream(state.activeCaseId);
      }
    });

    document.getElementById("chkHubsOnly").addEventListener("change", initGraphCanvas);
    document.getElementById("btnRelayoutGraph").addEventListener("click", initGraphCanvas);
    document.getElementById("noticeStatusFilter").addEventListener("change", loadApprovals);

    document.getElementById("btnScanUrl").addEventListener("click", scanUrl);
    document.getElementById("btnScanEmail").addEventListener("click", scanEmail);

    document.getElementById("btnResetDemo").addEventListener("click", async () => {
      if (!confirm("Reset database to the 5 seeded Tamil Nadu synthetic cases?")) return;
      await api("/api/admin/reset", { method: "POST", body: "{}" });
      state.activeCaseId = null;
      showToast("Demo database reset cleanly.");
      switchView("dashboard");
    });

    // Copilot drawer
    const drawer = document.getElementById("copilotDrawer");
    document.getElementById("btnToggleCopilot").addEventListener("click", () => drawer.classList.toggle("open"));
    document.getElementById("btnCloseCopilot").addEventListener("click", () => drawer.classList.remove("open"));
    document.querySelectorAll("[data-q]").forEach((btn) =>
      btn.addEventListener("click", () => askCopilot(btn.dataset.q))
    );
    document.getElementById("copilotForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = document.getElementById("copilotInput");
      const q = inp.value.trim();
      if (!q) return;
      inp.value = "";
      askCopilot(q);
    });

    // Modal
    document.getElementById("btnCloseModal").addEventListener("click", () => document.getElementById("noticeModal").classList.add("hidden"));
    document.getElementById("btnCopyNotice").addEventListener("click", async () => {
      await navigator.clipboard.writeText(state.currentNoticeText);
      showToast("Notice text copied to clipboard.");
    });
    document.getElementById("btnPrintNotice").addEventListener("click", () => window.print());
  }

  bindEvents();
  loadDashboard();
})();
