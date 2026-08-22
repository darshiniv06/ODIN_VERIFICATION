// Application State Coordinator
const API_BASE = "/api";
let currentFindingId = null;

// ----------------------------------------------------
// Lightweight toast notifications -- replaces blocking alert() calls that
// used to freeze the whole tab (and, worse, kept sitting on top of the
// page mid-transition, which is part of what read as "the UI overlapping"
// after an upload/finding action). Auto-dismisses; stacks if more than one
// fires in quick succession.
// ----------------------------------------------------
function showToast(message, kind = "info") {
    let host = document.getElementById("toast-host");
    if (!host) {
        host = document.createElement("div");
        host.id = "toast-host";
        document.body.appendChild(host);
    }
    const toast = document.createElement("div");
    toast.className = `toast toast-${kind}`;
    toast.textContent = message;
    host.appendChild(toast);
    requestAnimationFrame(() => toast.classList.add("toast-visible"));
    setTimeout(() => {
        toast.classList.remove("toast-visible");
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}

// Routing Map
const PAGES = {
    "dashboard-page": loadDashboard,
    "findings-page": loadFindings,
    "queue-page": loadQueue,
    "evidence-page": loadLogs,
    "reports-page": loadReports,
    "targets-page": loadTargets,
    "tools-page": loadTools,
    "scorecard-page": loadScorecard,
    "privacy-page": loadPrivacyAudit,
    "architecture-page": () => {}
};

document.addEventListener("DOMContentLoaded", () => {
    initRouter();
    initUploadListener();
    initGlobalListeners();
    // Default load
    loadDashboard();
});

// Router configuration
function initRouter() {
    const menuItems = document.querySelectorAll(".topnav-menu .menu-item");
    menuItems.forEach(item => {
        item.addEventListener("click", (e) => {
            e.preventDefault();
            const targetPage = item.getAttribute("data-page");
            switchPage(targetPage, item);
        });
    });

    // Handle initial hash routing
    if (window.location.hash) {
        const hash = window.location.hash.replace("#", "");
        const targetItem = document.querySelector(`.topnav-menu a[href="#${hash}"]`);
        if (targetItem) {
            const targetPage = targetItem.getAttribute("data-page");
            switchPage(targetPage, targetItem);
            return;
        }
    }
}

function switchPage(pageId, menuItem = null) {
    // View Transitions API: bento cells / page content morph instead of
    // hard-cutting on navigation. Falls back silently (and respects
    // prefers-reduced-motion via the CSS ::view-transition rules) when
    // unsupported -- this must never block navigation.
    const prefersReducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (document.startViewTransition && !prefersReducedMotion) {
        document.startViewTransition(() => _switchPageInner(pageId, menuItem));
    } else {
        _switchPageInner(pageId, menuItem);
    }
}

function _switchPageInner(pageId, menuItem = null) {
    // Toggle active menu class
    if (menuItem) {
        document.querySelectorAll(".topnav-menu .menu-item").forEach(i => i.classList.remove("active"));
        menuItem.classList.add("active");

        // Update URL hash
        window.location.hash = menuItem.getAttribute("href");
    }

    // Toggle active page view
    document.querySelectorAll(".page-view").forEach(view => {
        view.classList.remove("active");
    });
    const activeView = document.getElementById(pageId);
    if (activeView) {
        activeView.classList.add("active");
    }

    // Update Header title
    const pageTitle = menuItem ? menuItem.textContent.trim() : "Details";
    document.getElementById("page-title").textContent = pageTitle;

    // Execute page-specific data loader
    if (PAGES[pageId]) {
        PAGES[pageId]();
    }
}

// ----------------------------------------------------
// 1. DASHBOARD CONTROLLER (bento grid)
// ----------------------------------------------------
const VULN_TYPE_META = [
    { key: "sqli", label: "SQLi", cls: "sev-critical" },
    { key: "xss", label: "XSS", cls: "sev-high" },
    { key: "csrf", label: "CSRF", cls: "sev-medium" },
    { key: "lfi", label: "LFI", cls: "sev-high" },
    { key: "open_redirect", label: "Open Redirect", cls: "sev-medium" },
    { key: "crlf", label: "CRLF", cls: "sev-low" }
];

async function loadDashboard() {
    // Skeleton state: never a bare spinner -- the hero number and detail
    // rows show a pulsing placeholder until real data lands.
    document.querySelectorAll("#dashboard-page .skeleton-value").forEach(el => el.classList.add("is-loading"));

    try {
        const response = await fetch(`${API_BASE}/results/stats`);
        const stats = await response.json();

        // ---- Hero cell: reduction-rate arc + detail rows ----
        const rate = stats.reduction_rate || 0;
        const circumference = 2 * Math.PI * 52;
        const arcFill = document.getElementById("hero-arc-fill");
        arcFill.style.strokeDasharray = `${circumference}`;
        arcFill.style.strokeDashoffset = `${circumference - (circumference * Math.min(rate, 100) / 100)}`;
        document.getElementById("stat-reduction").textContent = `${rate}%`;
        document.getElementById("stat-total").textContent = stats.cards.total;
        document.getElementById("stat-fp").textContent = stats.cards.false_positives;
        document.getElementById("stat-pending").textContent = stats.cards.pending;

        // ---- Verdict breakdown: simple clickable chips, not a percentage-width bar ----
        const chips = [
            { label: "True Positive", count: stats.status.tp, cls: "chip-tp", status: "TRUE_POSITIVE" },
            { label: "False Positive", count: stats.status.fp, cls: "chip-fp", status: "FALSE_POSITIVE" },
            { label: "Unverifiable", count: stats.status.unverifiable, cls: "chip-unv", status: "UNVERIFIABLE" },
            { label: "Pending", count: stats.status.pending, cls: "chip-pending", status: "PENDING" }
        ];
        const chipRow = document.getElementById("status-chip-row");
        chipRow.innerHTML = chips.map(c => `
            <button type="button" class="status-chip ${c.cls}" data-status="${c.status}" onclick="filterByStatus('${c.status}')">
                <span class="status-chip-count">${c.count}</span>
                <span class="status-chip-label">${c.label}</span>
            </button>
        `).join("");

        // ---- Vulnerability-class mini-grid ----
        const vulnGrid = document.getElementById("vuln-mini-grid");
        vulnGrid.innerHTML = VULN_TYPE_META.map(v => `
            <div class="vuln-mini-cell ${v.cls}">
                <span class="vuln-mini-count">${stats.distribution[v.key] || 0}</span>
                <span class="vuln-mini-label">${v.label}</span>
            </div>
        `).join("");

        // ---- Needs-review flagged cell ----
        const reviewCount = stats.cards.needs_review || 0;
        document.getElementById("stat-needs-review").textContent = reviewCount;
        document.getElementById("bento-review-cell").classList.toggle("is-flagged", reviewCount > 0);

        document.querySelectorAll("#dashboard-page .skeleton-value").forEach(el => el.classList.remove("is-loading"));

        // ---- Live queue mini-list ----
        loadMiniQueue();

    } catch (error) {
        console.error("Error loading dashboard stats:", error);
    }
}

async function loadMiniQueue() {
    try {
        const res = await fetch(`${API_BASE}/verification/queue`);
        const queue = await res.json();
        const active = queue.filter(q => q.status === "In Progress" || q.status === "Queued").slice(0, 8);
        const list = document.getElementById("mini-queue-list");

        if (!active.length) {
            list.innerHTML = `<p class="text-muted" style="font-size:12px;">Queue idle. Upload findings or run bulk replay to populate.</p>`;
            return;
        }

        list.innerHTML = active.map(q => `
            <div class="mini-queue-row">
                <span class="mini-queue-status ${q.status === 'In Progress' ? 'is-running' : ''}"></span>
                <span class="mini-queue-id">${escapeHtml(q.finding_id)}</span>
                <span class="mini-queue-type">${escapeHtml(q.vulnerability_type)}</span>
                <span class="mini-queue-tool">${escapeHtml(q.tool)}</span>
            </div>
        `).join("");
    } catch (err) {
        console.error("Error loading live queue:", err);
    }
}

function filterByStatus(status) {
    const menuItem = document.querySelector(`.topnav-menu a[data-page="findings-page"]`);
    switchPage("findings-page", menuItem);
    const select = document.getElementById("filter-status");
    select.value = status === "PENDING" ? "PENDING" : status;
    loadFindings();
}
window.filterByStatus = filterByStatus;

// ----------------------------------------------------
// 2. FINDINGS LIST CONTROLLER
// ----------------------------------------------------
async function loadFindings() {
    const typeFilter = document.getElementById("filter-type").value;
    const severityFilter = document.getElementById("filter-severity").value;
    const statusFilter = document.getElementById("filter-status").value;
    const searchQuery = document.getElementById("finding-search").value.toLowerCase();

    let url = `${API_BASE}/findings?`;
    if (typeFilter) url += `type=${typeFilter}&`;
    if (severityFilter) url += `severity=${severityFilter}&`;
    if (statusFilter) url += `status=${statusFilter}&`;

    try {
        const response = await fetch(url);
        const findings = await response.json();

        // Retrieve statuses of all findings
        const resResponse = await fetch(`${API_BASE}/results`);
        const results = await resResponse.json();
        const statusMap = {};
        results.forEach(r => { statusMap[r.finding_id] = r.status; });

        const tableBody = document.getElementById("findings-table-body");
        tableBody.innerHTML = "";

        // Filter search locally for fast responsive feedback
        const filtered = findings.filter(f => 
            f.finding_id.toLowerCase().includes(searchQuery) ||
            f.url.toLowerCase().includes(searchQuery) ||
            f.title.toLowerCase().includes(searchQuery)
        );

        if (filtered.length === 0) {
            tableBody.innerHTML = `<tr><td colspan="7" class="text-muted" style="text-align:center; padding: 40px;">No findings found. Ingest a scanner report or clear filters.</td></tr>`;
            return;
        }

        filtered.forEach((f, idx) => {
            const verificationStatus = statusMap[f.finding_id] || "PENDING";
            let statusBadge = "";
            
            if (verificationStatus === "TRUE_POSITIVE") {
                statusBadge = `<span class="badge badge-success">🟢 Verified</span>`;
            } else if (verificationStatus === "FALSE_POSITIVE") {
                statusBadge = `<span class="badge badge-danger">🔴 False Positive</span>`;
            } else if (verificationStatus === "UNVERIFIABLE") {
                statusBadge = `<span class="badge badge-warning">🟡 Unverifiable</span>`;
            } else {
                statusBadge = `<span class="badge badge-muted">⏳ Pending</span>`;
            }

            const tr = document.createElement("tr");
            tr.style.cursor = "pointer";
            tr.onclick = () => showFindingDetails(f.finding_id);
            tr.innerHTML = `
                <td style="font-weight: 600; color: var(--accent-color);">${escapeHtml(f.finding_id)}</td>
                <td><span class="code-font">${escapeHtml(f.vulnerability_type)}</span></td>
                <td><span class="text-${f.severity === 'Critical' || f.severity === 'High' ? 'danger' : 'warning'}">${escapeHtml(f.severity)}</span></td>
                <td>${escapeHtml(f.scanner)}</td>
                <td class="code-font" style="max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(f.url)}</td>
                <td>${statusBadge}</td>
                <td><button class="btn btn-secondary btn-sm" onclick="event.stopPropagation(); showFindingDetails('${escapeHtml(f.finding_id)}')">Inspect</button></td>
            `;
            tableBody.appendChild(tr);
        });

        // Auto select the first finding if none selected or on fresh upload load
        if (filtered.length > 0 && !currentFindingId) {
            showFindingDetails(filtered[0].finding_id);
        }

    } catch (error) {
        console.error("Error loading findings:", error);
    }
}

// ----------------------------------------------------
// 3. DETAILED FINDING VIEW CONTROLLER
// ----------------------------------------------------
async function showFindingDetails(findingId) {
    currentFindingId = findingId;
    switchPage("finding-detail-page");
    
    // Clear old displays
    document.getElementById("code-orig-request").textContent = "Loading...";
    document.getElementById("code-verify-request").textContent = "Loading...";
    document.getElementById("ai-commentary").innerHTML = "<p>Analyzing...</p>";
    document.getElementById("pipeline-steps-container").innerHTML = "";

    try {
        // Fetch Finding Context
        const fResponse = await fetch(`${API_BASE}/findings/${findingId}`);
        const data = await fResponse.json();
        const finding = data.finding;
        const originalRequestText = data.original_request;

        document.getElementById("detail-title").textContent = finding.title;
        document.getElementById("detail-subtitle").textContent = `Finding ${finding.finding_id}`;
        
        document.getElementById("meta-severity").textContent = finding.severity;
        document.getElementById("meta-severity").className = `text-${finding.severity === 'Critical' || finding.severity === 'High' ? 'danger' : 'warning'}`;
        document.getElementById("meta-scanner").textContent = finding.scanner;
        document.getElementById("meta-confidence").textContent = finding.confidence;
        document.getElementById("meta-url").textContent = finding.url;
        document.getElementById("meta-parameter").textContent = finding.parameter || "N/A";
        
        let verifierName = "CustomVerifier (Custom)";
        if (finding.vulnerability_type === "SQL_INJECTION") verifierName = "SqliVerifier (SQLMap)";
        else if (finding.vulnerability_type === "XSS") verifierName = "XssVerifier (Dalfox)";
        else if (finding.vulnerability_type === "CSRF") verifierName = "CsrfVerifier (Custom)";
        document.getElementById("meta-verifier").textContent = verifierName;

        document.getElementById("meta-description").textContent = finding.evidence || "No description provided by scanner.";

        // Populate Request Panel
        document.getElementById("code-orig-request").textContent = originalRequestText;

        // Try to fetch Verification Outcome Result
        const resResponse = await fetch(`${API_BASE}/results/${findingId}`);
        
        if (resResponse.status === 200) {
            const result = await resResponse.json();
            renderVerificationDetails(result, finding);
        } else {
            // Not verified yet
            renderPendingDetails(finding);
        }

        // Active tab reset to HTTP Context
        document.querySelectorAll(".tab-btn").forEach(btn => btn.classList.remove("active"));
        document.querySelector('.tab-btn[data-tab="tab-request"]').classList.add("active");
        document.querySelectorAll(".tab-content").forEach(content => content.classList.remove("active"));
        document.getElementById("tab-request").classList.add("active");

    } catch (error) {
        console.error("Error loading finding details:", error);
    }
}

function renderVerificationDetails(result, finding) {
    // Badge status header
    const badgeContainer = document.getElementById("detail-badge-container");
    let statusClass = "badge-muted";
    let text = "PENDING";
    
    if (result.status === "TRUE_POSITIVE") { statusClass = "badge-success"; text = "🟢 VERIFIED TP"; }
    else if (result.status === "FALSE_POSITIVE") { statusClass = "badge-danger"; text = "🔴 FALSE POSITIVE"; }
    else if (result.status === "UNVERIFIABLE") { statusClass = "badge-warning"; text = "🟡 UNVERIFIABLE"; }
    
    badgeContainer.innerHTML = `<span class="badge ${statusClass}" style="font-size:14px; padding: 6px 14px;">${text}</span>`;

    // Populate Replay Request
    document.getElementById("code-verify-request").textContent = result.request_summary || "N/A";

    // Populate Evidence Tab
    document.getElementById("evidence-status").textContent = result.status;
    document.getElementById("evidence-exec").textContent = result.errors ? "Failed" : "Completed";
    document.getElementById("evidence-time").textContent = `${result.execution_time.toFixed(2)}s`;

    // OWASP/CWE auto-tagging (hackathon novelty #5) + corroboration (novelty #1)
    const vreport = result.verification_report || {};
    const tags = vreport.owasp_cwe_tags || {};
    document.getElementById("evidence-owasp").textContent = tags.owasp_top10_2021 || "N/A";
    document.getElementById("evidence-cwe").textContent = (tags.cwe && tags.cwe.length) ? tags.cwe.join(", ") : "N/A";

    const corro = (result.evidence || {}).corroboration;
    const corroEl = document.getElementById("evidence-corroboration");
    if (corro && corro.agrees) {
        corroEl.innerHTML = `<span class="badge badge-success">✔ Confirmed independently by ${escapeHtml(result.tool_used)} AND ${escapeHtml(corro.tool)} (${escapeHtml(corro.technique)})</span>`;
    } else if (corro) {
        corroEl.textContent = `${corro.tool} did not independently reproduce this finding.`;
    } else {
        corroEl.textContent = "Not applicable";
    }

    // Verdict logger
    let ev = result.evidence || {};
    let targetReachable = ev.target_reachable !== false ? "YES" : "NO";
    let replayCompleted = ev.verification_completed !== false ? "YES" : "NO";
    let vulnDetected = ev.vulnerability_detected ? "YES" : "NO";
    let contentType = (finding.headers && (finding.headers["Content-Type"] || finding.headers["content-type"])) || "application/json";
    
    let structuredEvidence = 
`${result.status.replace('_', '-')} VERIFICATION EVIDENCE

Scanner Finding
--------------------------------
Type: ${finding.vulnerability_type}
Scanner: ${finding.scanner}
Parameter: ${finding.parameter || 'N/A'}

Replay Verification
--------------------------------
Method: ${finding.method}
Target: ${finding.url}
Content-Type: ${contentType}
Target Reachable: ${targetReachable}
Replay Completed: ${replayCompleted}

Verification Engine
--------------------------------
Tool: ${result.tool_used}
Execution Status: ${ev.execution_status || 'COMPLETED'}
Parameter Tested: ${ev.parameter || finding.parameter || 'N/A'}
Vulnerability Detected: ${vulnDetected}

Evidence
--------------------------------
${ev.details || result.reason || 'No confirmed vulnerability indicators detected.'}

Final Classification
--------------------------------
${result.status}`;

    document.getElementById("evidence-verdict-log").textContent = structuredEvidence;

    // XSS PoC screenshot (hackathon novelty #4)
    const pocCard = document.getElementById("poc-screenshot-card");
    const pocImg = document.getElementById("poc-screenshot-img");
    if (ev.poc_screenshot) {
        pocImg.src = ev.poc_screenshot;
        pocCard.style.display = "block";
    } else {
        pocCard.style.display = "none";
    }

    // AI explainer
    document.getElementById("ai-commentary").innerHTML = `<p>${escapeHtml(result.ai_explanation).replace(/\n/g, '<br>')}</p>`;

    // Generate Pipeline Diagram
    renderPipelineSteps(result.status, result.vulnerability_type, result.tool_used);
}

function renderPendingDetails(finding) {
    const badgeContainer = document.getElementById("detail-badge-container");
    badgeContainer.innerHTML = `<span class="badge badge-muted" style="font-size:14px; padding: 6px 14px;">⏳ PENDING</span>`;
    
    document.getElementById("code-verify-request").textContent = "Verification request not replayed yet.";
    document.getElementById("evidence-status").textContent = "PENDING";
    document.getElementById("evidence-exec").textContent = "Not Started";
    document.getElementById("evidence-time").textContent = "0.0s";
    document.getElementById("evidence-owasp").textContent = "N/A";
    document.getElementById("evidence-cwe").textContent = "N/A";
    document.getElementById("evidence-corroboration").textContent = "Not applicable";
    document.getElementById("evidence-verdict-log").textContent = "Replay verification to inspect logs.";
    document.getElementById("poc-screenshot-card").style.display = "none";
    document.getElementById("ai-commentary").innerHTML = "<p class='text-muted'>No AI analysis available. Execute live replay verification first.</p>";

    renderPipelineSteps("PENDING", finding.vulnerability_type, finding.vulnerability_type === "SQL_INJECTION" ? "SQLMap" : finding.vulnerability_type === "XSS" ? "Dalfox" : "Custom");
}

function renderPipelineSteps(status, type, tool) {
    const container = document.getElementById("pipeline-steps-container");
    container.innerHTML = "";

    const steps = [
        { name: "Finding Ingested", desc: "Successfully parsed scan JSON alert." },
        { name: "Metadata Normalized", desc: "Mapped raw threat structure to standard CWE." },
        { name: "Verifier Loaded", desc: `Selected verifier engine class for ${type}.` },
        { name: "Harness Scope Allowed", desc: "Target hostname and IP validated inside authorize lab network." },
        { name: `${tool} Executed`, desc: "Launched security client test probes." },
        { name: "Response Analyzed", desc: "Scanned response signatures for reflection/DB errors." },
        { name: "Rule Engine Classification", desc: "Executed verification criteria mapping rules." }
    ];

    steps.forEach((step, idx) => {
        const stepDiv = document.createElement("div");
        stepDiv.className = "pipeline-step";
        
        let stepStatus = "pending";
        if (status !== "PENDING") {
            if (status === "UNVERIFIABLE" && idx >= 4) {
                stepStatus = (idx === 4) ? "failed" : "pending";
            } else {
                stepStatus = "completed";
            }
        }
        
        if (stepStatus === "completed") stepDiv.classList.add("completed");
        else if (stepStatus === "failed") stepDiv.classList.add("failed");
        else if (status === "PENDING" && idx === 0) stepDiv.classList.add("active");

        stepDiv.innerHTML = `
            <div class="step-marker">
                <div class="step-circle">${idx + 1}</div>
                ${idx < steps.length - 1 ? '<div class="step-line"></div>' : ''}
            </div>
            <div class="step-details">
                <strong>${step.name}</strong>
                <p>${step.desc}</p>
            </div>
        `;
        container.appendChild(stepDiv);
    });
}

// ----------------------------------------------------
// 4. VERIFICATION QUEUE CONTROLLER
// ----------------------------------------------------
async function loadQueue() {
    try {
        const response = await fetch(`${API_BASE}/verification/queue`);
        const queue = await response.json();
        
        const body = document.getElementById("queue-table-body");
        body.innerHTML = "";

        if (queue.length === 0) {
            body.innerHTML = `<tr><td colspan="6" class="text-muted" style="text-align:center; padding: 40px;">No verification tasks. Ingest findings to populate queue.</td></tr>`;
            return;
        }

        queue.forEach(q => {
            let statusSpan = "";
            if (q.status === "Completed") statusSpan = `<span class="badge badge-success">✓ Completed</span>`;
            else if (q.status === "Running") statusSpan = `<span class="badge badge-primary">⚡ Running</span>`;
            else statusSpan = `<span class="badge badge-muted">⏳ Queued</span>`;

            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td style="font-weight:600; color:var(--accent-color);">${escapeHtml(q.finding_id)}</td>
                <td>${escapeHtml(q.title)}</td>
                <td><span class="code-font">${escapeHtml(q.vulnerability_type)}</span></td>
                <td>${escapeHtml(q.verifier)}</td>
                <td>${escapeHtml(q.tool)}</td>
                <td>${statusSpan}</td>
            `;
            body.appendChild(tr);
        });
    } catch (e) {
        console.error("Error loading queue:", e);
    }
}

// ----------------------------------------------------
// 5. EVIDENCE LOGS CONTROLLER
// ----------------------------------------------------
async function loadLogs() {
    try {
        const response = await fetch(`${API_BASE}/verification/logs`);
        const logs = await response.json();
        
        const body = document.getElementById("logs-table-body");
        body.innerHTML = "";

        if (logs.length === 0) {
            body.innerHTML = `<tr><td colspan="7" class="text-muted" style="text-align:center; padding: 40px;">No execution logs found. Run live verification.</td></tr>`;
            return;
        }

        logs.forEach(log => {
            const dateStr = new Date(log.timestamp).toLocaleTimeString();
            let statusBadge = log.status === "SUCCESS" ? `<span class="text-success" style="font-weight:600;">SUCCESS</span>` : `<span class="text-danger" style="font-weight:600;">FAILED</span>`;
            
            let classBadge = "";
            if (log.result_status === "TRUE_POSITIVE") classBadge = `<span class="badge badge-success">TP</span>`;
            else if (log.result_status === "FALSE_POSITIVE") classBadge = `<span class="badge badge-danger">FP</span>`;
            else classBadge = `<span class="badge badge-warning">UNV</span>`;

            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td class="text-muted">${escapeHtml(dateStr)}</td>
                <td style="font-weight:600;">${escapeHtml(log.finding_id)}</td>
                <td>${escapeHtml(log.verifier)}</td>
                <td>${escapeHtml(log.tool)}</td>
                <td class="code-font" style="max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(log.target)}</td>
                <td>${statusBadge}</td>
                <td>${classBadge}</td>
            `;
            body.appendChild(tr);
        });
    } catch (e) {
        console.error("Error loading execution logs:", e);
    }
}

// ----------------------------------------------------
// 6. REPORTS VIEW CONTROLLER
// ----------------------------------------------------
// ----------------------------------------------------
// 6. REPORTS VIEW CONTROLLER
// ----------------------------------------------------
async function loadReports() {
    try {
        const response = await fetch(`${API_BASE}/results/report`);
        const report = await response.json();
        const stats = report.statistics;

        // Populate Header Metadata
        document.getElementById("rep-id").textContent = report.report_id;
        document.getElementById("rep-date").textContent = new Date(report.generated_at).toLocaleString();
        document.getElementById("rep-scanners").textContent = report.scanners.join(", ");
        document.getElementById("rep-total").textContent = stats.total_findings;

        // Executive Summary stats
        document.getElementById("rep-stat-total").textContent = stats.total_findings;
        document.getElementById("rep-stat-tp").textContent = stats.verified_tp;
        document.getElementById("rep-stat-fp").textContent = stats.false_positives;
        document.getElementById("rep-stat-unv").textContent = stats.unverifiable;
        document.getElementById("rep-stat-pending").textContent = stats.pending;

        // Vulnerability Distribution Bars (Report)
        const repVulnBars = document.getElementById("rep-vuln-bars");
        repVulnBars.innerHTML = "";
        const distTotal = stats.total_findings || 1;
        const vulnDistribution = [
            { label: "SQL Injection", count: stats.distribution.sqli, class: "bg-info" },
            { label: "XSS", count: stats.distribution.xss, class: "bg-success" },
            { label: "CSRF", count: stats.distribution.csrf, class: "bg-warning" },
            { label: "Other", count: stats.distribution.other, class: "bg-muted" }
        ];
        vulnDistribution.forEach(item => {
            const percentage = (item.count / distTotal) * 100;
            const barRow = document.createElement("div");
            barRow.className = "bar-row";
            barRow.innerHTML = `
                <span class="bar-label">${item.label}</span>
                <div class="bar-wrapper">
                    <div class="bar-fill ${item.class}" style="width: ${percentage}%;"></div>
                </div>
                <span class="bar-value">${item.count}</span>
            `;
            repVulnBars.appendChild(barRow);
        });

        // Verification Outcome Overview Bars (Report)
        const repStatusBars = document.getElementById("rep-status-bars");
        repStatusBars.innerHTML = "";
        const statusDistribution = [
            { label: "TRUE POSITIVE", count: stats.verified_tp, class: "bg-success" },
            { label: "FALSE POSITIVE", count: stats.false_positives, class: "bg-danger" },
            { label: "UNVERIFIABLE", count: stats.unverifiable, class: "bg-warning" },
            { label: "PENDING", count: stats.pending, class: "bg-muted" }
        ];
        statusDistribution.forEach(item => {
            const percentage = (item.count / distTotal) * 100;
            const barRow = document.createElement("div");
            barRow.className = "bar-row";
            barRow.innerHTML = `
                <span class="bar-label">${item.label}</span>
                <div class="bar-wrapper">
                    <div class="bar-fill ${item.class}" style="width: ${percentage}%;"></div>
                </div>
                <span class="bar-value">${item.count}</span>
            `;
            repStatusBars.appendChild(barRow);
        });

        // False Positive Metric Section
        document.getElementById("rep-fp-rate").textContent = `${stats.reduction_rate}%`;
        document.getElementById("rep-fp-count").textContent = stats.false_positives;

        const reasonsList = document.getElementById("rep-reasons-list");
        reasonsList.innerHTML = "";
        if (stats.rejection_reasons && stats.rejection_reasons.length > 0) {
            stats.rejection_reasons.forEach(item => {
                const li = document.createElement("li");
                li.innerHTML = `<strong>${escapeHtml(item.finding_id)}:</strong> ${escapeHtml(item.reason)}`;
                reasonsList.appendChild(li);
            });
        } else {
            const li = document.createElement("li");
            li.className = "text-muted";
            li.textContent = "No false positives identified in this assessment.";
            reasonsList.appendChild(li);
        }

        // Findings Inventory Table
        const repTableBody = document.getElementById("rep-table-body");
        repTableBody.innerHTML = "";
        
        if (report.findings.length === 0) {
            repTableBody.innerHTML = `<tr><td colspan="7" class="text-muted" style="text-align:center; padding:20px;">No findings in inventory yet.</td></tr>`;
        } else {
            report.findings.forEach(f => {
                const tr = document.createElement("tr");
                tr.innerHTML = `
                    <td style="font-weight:600; color:var(--accent-color);">${escapeHtml(f.finding_id)}</td>
                    <td><span class="code-font">${escapeHtml(f.vulnerability_type)}</span></td>
                    <td><span class="${getSeverityClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
                    <td>${escapeHtml(f.scanner)}</td>
                    <td><span class="code-font">${escapeHtml(f.verification.tool_used)}</span></td>
                    <td>${getStatusBadge(f.verification.status)}</td>
                    <td><span class="badge badge-muted">${escapeHtml(f.verification.confidence)}</span></td>
                `;
                repTableBody.appendChild(tr);
            });
        }

        // Accordion Detailed Evidence Log
        const accordionContainer = document.getElementById("rep-accordion-container");
        accordionContainer.innerHTML = "";

        if (report.findings.length === 0) {
            accordionContainer.innerHTML = `<p class="text-muted" style="text-align:center; padding:20px;">No verification details available.</p>`;
        } else {
            report.findings.forEach(f => {
                const accordionItem = document.createElement("div");
                accordionItem.className = "accordion-item";
                accordionItem.id = `accordion-${f.finding_id}`;
                
                const fid = escapeHtml(f.finding_id);
                accordionItem.innerHTML = `
                    <div class="accordion-header" onclick="toggleReportAccordion('${fid}')">
                        <div class="header-left">
                            <span class="accordion-id">${fid}</span>
                            <span class="accordion-title">${escapeHtml(f.title)}</span>
                        </div>
                        <div class="header-right">
                            <span class="badge ${getSeverityClass(f.severity)}">${escapeHtml(f.severity)}</span>
                            ${getStatusBadge(f.verification.status)}
                            <span class="arrow-icon">▼</span>
                        </div>
                    </div>
                    <div class="accordion-content" id="content-${fid}" style="display:none;">
                        <div class="finding-details-grid">
                            <div class="details-column">
                                <table class="meta-table" style="width:100%;">
                                    <tr>
                                        <td>Vulnerability Type</td>
                                        <td>${escapeHtml(f.vulnerability_type)}</td>
                                    </tr>
                                    <tr>
                                        <td>Severity</td>
                                        <td><span class="${getSeverityClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
                                    </tr>
                                    <tr>
                                        <td>Scanner Source</td>
                                        <td>${escapeHtml(f.scanner)}</td>
                                    </tr>
                                    <tr>
                                        <td>Target URL</td>
                                        <td class="code-font" style="word-break:break-all;">${escapeHtml(f.url)}</td>
                                    </tr>
                                    <tr>
                                        <td>HTTP Method</td>
                                        <td>${escapeHtml(f.method)}</td>
                                    </tr>
                                    <tr>
                                        <td>Target Parameter</td>
                                        <td class="code-font">${escapeHtml(f.parameter) || 'N/A'}</td>
                                    </tr>
                                </table>
                            </div>
                            <div class="details-column">
                                <table class="meta-table" style="width:100%;">
                                    <tr>
                                        <td>Verification Status</td>
                                        <td>${getStatusBadge(f.verification.status)}</td>
                                    </tr>
                                    <tr>
                                        <td>Verification Engine</td>
                                        <td>${escapeHtml(f.verification.verifier)}</td>
                                    </tr>
                                    <tr>
                                        <td>Verification Tool</td>
                                        <td>${escapeHtml(f.verification.tool_used)}</td>
                                    </tr>
                                    <tr>
                                        <td>Confidence</td>
                                        <td><span class="badge badge-muted">${escapeHtml(f.verification.confidence)}</span></td>
                                    </tr>
                                    <tr>
                                        <td>Execution Time</td>
                                        <td>${f.verification.execution_time.toFixed(2)}s</td>
                                    </tr>
                                </table>
                            </div>
                        </div>

                        <div class="reason-box">
                            <strong>Deterministic Reason:</strong>
                            <p>${escapeHtml(f.verification.reason)}</p>
                        </div>

                        <div class="evidence-block">
                            <h4>Technical Evidence Logs</h4>
                            <div class="evidence-tabs">
                                <div class="evidence-tab-headers">
                                    <button class="ev-tab-btn active" onclick="switchEvTab(event, '${fid}', 'ev-http')">HTTP Evidence</button>
                                    <button class="ev-tab-btn" onclick="switchEvTab(event, '${fid}', 'ev-tool')">Tool Output</button>
                                    <button class="ev-tab-btn" onclick="switchEvTab(event, '${fid}', 'ev-ai')">🤖 AI Analyst Explanation</button>
                                    <button class="ev-tab-btn" onclick="switchEvTab(event, '${fid}', 'ev-raw')">Raw JSON Evidence</button>
                                </div>

                                <div class="ev-tab-content active" id="ev-http-${fid}">
                                    <h5>Original vs Replay HTTP Summary</h5>
                                    <div class="http-compare-grid">
                                        <div>
                                            <strong>Original Scanner Info / Request</strong>
                                            <pre><code>${escapeHtml(f.scanner_evidence) || 'N/A'}</code></pre>
                                        </div>
                                        <div>
                                            <strong>Verification Replay Request</strong>
                                            <pre><code>${escapeHtml(f.verification.request_summary) || 'N/A'}</code></pre>
                                        </div>
                                    </div>
                                    <div style="margin-top: 15px;">
                                        <strong>Replay Response Header/Body Signature</strong>
                                        <pre><code>${escapeHtml(f.verification.response_summary) || 'N/A'}</code></pre>
                                    </div>
                                </div>

                                <div class="ev-tab-content" id="ev-tool-${fid}" style="display:none;">
                                    <h5>Tool Process Verdict & Logs</h5>
                                    <pre><code>${escapeHtml(formatToolEvidence(f.verification.evidence)) || 'No tool evidence collected.'}</code></pre>
                                </div>

                                <div class="ev-tab-content" id="ev-ai-${fid}" style="display:none;">
                                    <h5>AI Commentary Explanation</h5>
                                    <p style="font-size:13px; line-height:1.6; color:var(--text-secondary);">${f.verification.ai_explanation ? escapeHtml(f.verification.ai_explanation).replace(/\n/g, '<br>') : 'Pending live replay.'}</p>
                                </div>

                                <div class="ev-tab-content" id="ev-raw-${fid}" style="display:none;">
                                    <h5>Raw JSON Result Payload</h5>
                                    <pre><code>${escapeHtml(JSON.stringify(f.verification, null, 2))}</code></pre>
                                </div>
                            </div>
                        </div>

                        <div class="execution-footer">
                            <span><strong>Execution Tool:</strong> ${escapeHtml(f.verification.tool_used)} (${escapeHtml(f.execution.status)})</span>
                            <span><strong>Execution Duration:</strong> ${f.execution.execution_time.toFixed(2)}s</span>
                            <span><strong>Timestamp:</strong> ${escapeHtml(f.execution.timestamp) || 'N/A'}</span>
                            <a href="#evidence" class="log-ref-link" onclick="scrollToLogs('${fid}')">🔍 View Audit Log</a>
                        </div>
                    </div>
                `;
                accordionContainer.appendChild(accordionItem);
            });
        }

        // Conclusion Text
        document.getElementById("rep-conclusion-text").textContent = report.conclusion;

    } catch (e) {
        console.error("Error loading structured JSON report:", e);
    }
}

// ----------------------------------------------------
// HELPER METHODS FOR ACCORDION ROUTING
// ----------------------------------------------------
function getSeverityClass(severity) {
    const s = severity.toLowerCase();
    if (s === 'critical' || s === 'high') return 'text-danger';
    if (s === 'medium') return 'text-warning';
    return 'text-muted';
}

function getStatusBadge(status) {
    if (status === 'TRUE_POSITIVE') return `<span class="badge badge-success">🟢 Verified TP</span>`;
    if (status === 'FALSE_POSITIVE') return `<span class="badge badge-danger">🔴 False Positive</span>`;
    if (status === 'UNVERIFIABLE') return `<span class="badge badge-warning">🟡 Unverifiable</span>`;
    return `<span class="badge badge-muted">⏳ Pending</span>`;
}

function formatToolEvidence(evidence) {
    if (!evidence) return 'No tool output available.';
    if (typeof evidence === 'string') return evidence;
    if (evidence.details || evidence.injections) {
        return `Details: ${evidence.details || 'N/A'}\n\nInjections Data:\n` + JSON.stringify(evidence.injections || {}, null, 2);
    }
    if (evidence.details || evidence.findings) {
        return `Details: ${evidence.details || 'N/A'}\n\nFindings Data:\n` + JSON.stringify(evidence.findings || {}, null, 2);
    }
    return JSON.stringify(evidence, null, 2);
}

function toggleReportAccordion(findingId) {
    const content = document.getElementById(`content-${findingId}`);
    const item = document.getElementById(`accordion-${findingId}`);
    const arrow = item.querySelector(".arrow-icon");
    if (content.style.display === "none") {
        content.style.display = "block";
        arrow.textContent = "▲";
        item.classList.add("active");
    } else {
        content.style.display = "none";
        arrow.textContent = "▼";
        item.classList.remove("active");
    }
}

function switchEvTab(event, findingId, tabName) {
    event.stopPropagation();
    const parent = event.currentTarget.closest(".evidence-tabs");
    
    // Deactivate all tab header buttons
    parent.querySelectorAll(".ev-tab-btn").forEach(btn => btn.classList.remove("active"));
    event.currentTarget.classList.add("active");
    
    // Hide all tab contents
    parent.querySelectorAll(".ev-tab-content").forEach(el => el.style.display = "none");
    
    // Show selected content
    const selectedContent = parent.querySelector(`#${tabName}-${findingId}`);
    if (selectedContent) {
        selectedContent.style.display = "block";
    }
}

function scrollToLogs(findingId) {
    const menuItem = document.querySelector(`.topnav-menu a[data-page="evidence-page"]`);
    switchPage("evidence-page", menuItem);
    
    setTimeout(() => {
        const rows = document.querySelectorAll("#logs-table-body tr");
        rows.forEach(row => {
            if (row.textContent.includes(findingId)) {
                row.scrollIntoView({ behavior: 'smooth', block: 'center' });
                row.style.backgroundColor = 'rgba(0, 136, 255, 0.15)';
                setTimeout(() => {
                    row.style.backgroundColor = '';
                }, 3000);
            }
        });
    }, 400);
}

// Bind methods to window for inline onclick handlers
window.toggleReportAccordion = toggleReportAccordion;
window.switchEvTab = switchEvTab;
window.scrollToLogs = scrollToLogs;

// ----------------------------------------------------
// 7. INTEGRATIONS STATUS CONTROLLER
// ----------------------------------------------------
async function loadTools() {
    try {
        const response = await fetch(`${API_BASE}/health`);
        const data = await response.json();
        
        // SQLMap badge
        const sqlmapBadge = document.getElementById("tool-status-sqlmap");
        sqlmapBadge.textContent = data.integrations.sqlmap_api;
        sqlmapBadge.className = data.integrations.sqlmap_api === "Connected" ? "badge badge-success" : "badge badge-warning";

        // Dalfox badge
        const dalfoxBadge = document.getElementById("tool-status-dalfox");
        dalfoxBadge.textContent = data.integrations.dalfox;
        dalfoxBadge.className = data.integrations.dalfox === "Connected" ? "badge badge-success" : "badge badge-warning";

        // CSRF (Wapiti) badge -- reflects whether the real Wapiti binary is
        // installed; CSRF verification still works either way via the
        // direct token-probe fallback, so this is informational not a hard failure.
        const csrfBadge = document.getElementById("tool-status-csrf");
        if (csrfBadge && data.integrations.wapiti) {
            csrfBadge.textContent = data.integrations.wapiti;
            csrfBadge.className = data.integrations.wapiti === "Connected" ? "badge badge-success" : "badge badge-warning";
        }

        // Loxs badge (LFI / Open Redirect / CRLF + corroboration + PoC screenshots)
        const loxsBadge = document.getElementById("tool-status-loxs");
        if (loxsBadge && data.integrations.loxs) {
            loxsBadge.textContent = data.integrations.loxs;
            loxsBadge.className = data.integrations.loxs === "Connected" ? "badge badge-success" : "badge badge-warning";
        }
        const loxsSeleniumBadge = document.getElementById("tool-status-loxs-selenium");
        if (loxsSeleniumBadge && data.integrations.loxs_selenium) {
            loxsSeleniumBadge.textContent = data.integrations.loxs_selenium;
            loxsSeleniumBadge.className = data.integrations.loxs_selenium === "Connected" ? "badge badge-success" : "badge badge-warning";
        }

    } catch (e) {
        console.error("Error checking tool integrations:", e);
    }
}

function loadScope() {
    // Harness and Scope is mostly layout details, statistics loaded dynamically can include allowed arrays
}

// ----------------------------------------------------
// 8. INTERACTIVE TRIGGERS: ACTIVE RUNS & UPLOADS
// ----------------------------------------------------
function initUploadListener() {
    const fileInput = document.getElementById("ingest-file");
    fileInput.addEventListener("change", async (e) => {
        const file = e.target.files[0];
        if (!file) return;

        // Auto-detect scanner type based on file layout contents
        const reader = new FileReader();
        reader.onload = async (evt) => {
            const text = evt.target.result;
            let scannerType = "Text";
            
            try {
                const parsed = JSON.parse(text);
                const looksLikeFlatFinding = (obj) => obj && typeof obj === "object" && ("title" in obj || "url" in obj);
                if (parsed.site || (parsed.alerts && Array.isArray(parsed.alerts))) {
                    scannerType = "ZAP";
                } else if (parsed.issues || (parsed.issue && !Array.isArray(parsed.issue))) {
                    scannerType = "Burp";
                } else if (Array.isArray(parsed) && parsed.length > 0 && looksLikeFlatFinding(parsed[0])) {
                    // Flat JSON array of finding objects (e.g. the sample
                    // findings file) -- ZapParser's flat-list branch handles
                    // this and returns every item, not just the first.
                    scannerType = "ZAP";
                } else if (looksLikeFlatFinding(parsed)) {
                    scannerType = "ZAP";
                }
            } catch (e) {
                // Robust XML Root Tag Detection for Burp Suite and OWASP ZAP
                const lower = text.toLowerCase();
                if (lower.includes("<owaspzapreport") || lower.includes("<alertitem")) {
                    scannerType = "ZAP";
                } else if (lower.includes("<issues") || lower.includes("<issue>") || lower.includes("<issue ") || lower.includes("burpversion")) {
                    scannerType = "Burp";
                }
            }

            // Perform Upload API
            const formData = new FormData();
            formData.append("file", file);

            try {
                const uploadBtn = document.querySelector("label[for=\"ingest-file\"]");
                uploadBtn.textContent = "⏳ Uploading...";
                
                const response = await fetch(`${API_BASE}/findings/upload?scanner_type=${scannerType}`, {
                    method: "POST",
                    body: formData
                });
                
                const resData = await response.json();
                if (response.ok) {
                    await loadFindings();
                    await loadDashboard();
                    // Interconnect: land the user directly on the page that
                    // shows what just happened, instead of leaving them on
                    // the upload control staring at a blocking alert().
                    if (resData.ids && Array.isArray(resData.ids) && resData.ids.length > 0) {
                        showFindingDetails(resData.ids[0]);
                    } else {
                        switchPage("findings-page", document.querySelector('[data-page="findings-page"]'));
                    }
                    showToast(`Upload successful — ingested ${resData.message}`, "success");
                } else {
                    showToast(`Upload failed: ${resData.detail}`, "error");
                }
            } catch (err) {
                showToast(`Upload request failed: ${err.message}`, "error");
            } finally {
                document.querySelector("label[for=\"ingest-file\"]").textContent = "📥 Upload Scan";
                fileInput.value = ""; // Reset
            }
        };
        reader.readAsText(file);
    });
}

function initGlobalListeners() {
    // 1. Live Replay single verification button
    const verifyNowBtn = document.getElementById("verify-now-btn");
    verifyNowBtn.addEventListener("click", async () => {
        if (!currentFindingId) return;

        verifyNowBtn.disabled = true;
        verifyNowBtn.textContent = "⏳ Executing Verification Replay...";
        
        // Show active state in pipeline UI
        const container = document.getElementById("pipeline-steps-container");
        const activeStep = container.querySelector(".pipeline-step.active");
        if (activeStep) activeStep.classList.remove("active");
        
        const firstCircle = container.querySelector(".step-circle");
        if (firstCircle) firstCircle.parentElement.parentElement.classList.add("active");

        // Extract available metadata from DOM synchronously
        const verifierText = document.getElementById("meta-verifier")?.textContent || "";
        let toolName = "Security Tool";
        if (verifierText.includes("SQLMap") || verifierText.includes("SQL")) toolName = "SQLMap";
        else if (verifierText.includes("Dalfox") || verifierText.includes("XSS")) toolName = "Dalfox";
        else if (verifierText.includes("Wapiti") || verifierText.includes("CSRF")) toolName = "Wapiti";

        const targetUrl = document.getElementById("meta-url")?.textContent || "-";
        const targetParam = document.getElementById("meta-parameter")?.textContent || "-";

        // Open Live Verification Console IMMEDIATELY and establish SSE connection
        openLiveConsole(currentFindingId, toolName, targetUrl, "POST", targetParam);

        try {
            const selectedMode = document.querySelector('input[name="sqli-mode"]:checked')?.value || "LITE";

            const res = await fetch(`${API_BASE}/verification/verify/${currentFindingId}?mode=${selectedMode}`, {
                method: "POST"
            });
            const result = await res.json();
            
            if (res.ok) {
                // Re-fetch details to draw result
                showFindingDetails(currentFindingId);
            } else {
                alert(`Verification failed: ${result.detail}`);
            }
        } catch (e) {
            alert(`Execution failed: ${e.message}`);
        } finally {
            verifyNowBtn.disabled = false;
            verifyNowBtn.textContent = "⚡ Execute Live Replay";
        }
    });

    // 2. Bulk replay run all button
    const runAllBtn = document.getElementById("run-all-btn");
    runAllBtn.addEventListener("click", async () => {
        runAllBtn.disabled = true;
        runAllBtn.textContent = "⏳ Starting Bulk Queue...";
        try {
            const response = await fetch(`${API_BASE}/verification/verify-all`, {
                method: "POST"
            });
            const data = await response.json();
            alert(data.message);
            loadQueue();
        } catch (e) {
            alert(`Bulk replay request failed: ${e.message}`);
        } finally {
            runAllBtn.disabled = false;
            runAllBtn.textContent = "⚡ Run Bulk Replay";
        }
    });

    // 3. Tab switching inside details view
    const tabBtns = document.querySelectorAll(".tab-btn");
    tabBtns.forEach(btn => {
        btn.addEventListener("click", () => {
            tabBtns.forEach(b => b.classList.remove("active"));
            btn.classList.add("active");

            const tabId = btn.getAttribute("data-tab");
            document.querySelectorAll(".tab-content").forEach(content => {
                content.classList.remove("active");
            });
            document.getElementById(tabId).classList.add("active");
        });
    });

    // 4. Back Nav Button
    document.getElementById("back-to-findings-btn").addEventListener("click", () => {
        const menuItem = document.querySelector(`.topnav-menu a[href="#findings"]`);
        switchPage("findings-page", menuItem);
    });

    // 5. Filters listeners
    document.getElementById("filter-type").addEventListener("change", loadFindings);
    document.getElementById("filter-severity").addEventListener("change", loadFindings);
    document.getElementById("filter-status").addEventListener("change", loadFindings);
    
    // Debounce search input matching
    let searchTimeout = null;
    document.getElementById("finding-search").addEventListener("input", () => {
        clearTimeout(searchTimeout);
        searchTimeout = setTimeout(loadFindings, 250);
    });

    // 6. Markdown download trigger
    document.getElementById("download-report-btn").addEventListener("click", () => {
        window.open(`${API_BASE}/results/report/markdown`, "_blank");
    });

    // 7. Print / Save PDF trigger
    document.getElementById("print-report-btn").addEventListener("click", () => {
        window.print();
    });

    // 8. Live Console Modal Listeners
    const closeBtn = document.getElementById("console-close-btn");
    if (closeBtn) {
        closeBtn.addEventListener("click", () => {
            const modal = document.getElementById("live-console-modal");
            if (modal) modal.style.display = "none";
            if (consoleEventSource) {
                consoleEventSource.close();
                consoleEventSource = null;
            }
        });
    }

    const clearBtn = document.getElementById("console-clear-btn");
    if (clearBtn) {
        clearBtn.addEventListener("click", () => {
            const body = document.getElementById("console-terminal-body");
            if (body) body.innerHTML = `<div class="terminal-welcome">[SYSTEM] Terminal cleared. Listening for new events...</div>`;
        });
    }

    // 9. Target Management Modal Listeners
    const openAddTargetBtn = document.getElementById("open-add-target-btn");
    if (openAddTargetBtn) {
        openAddTargetBtn.addEventListener("click", () => {
            const modal = document.getElementById("add-target-modal");
            if (modal) modal.style.display = "flex";
        });
    }

    const closeAddTargetBtn = document.getElementById("add-target-close-btn");
    const cancelAddTargetBtn = document.getElementById("add-target-cancel-btn");
    const hideAddTargetModal = () => {
        const modal = document.getElementById("add-target-modal");
        if (modal) modal.style.display = "none";
    };

    if (closeAddTargetBtn) closeAddTargetBtn.addEventListener("click", hideAddTargetModal);
    if (cancelAddTargetBtn) cancelAddTargetBtn.addEventListener("click", hideAddTargetModal);

    const addTargetForm = document.getElementById("add-target-form");
    if (addTargetForm) {
        addTargetForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const name = document.getElementById("target-input-name").value;
            const url = document.getElementById("target-input-url").value;
            const target_type = document.getElementById("target-input-type").value;
            const authorization_confirmed = document.getElementById("target-input-auth").checked;

            try {
                const res = await fetch(`${API_BASE}/targets`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        name,
                        url,
                        target_type,
                        authorization_confirmed
                    })
                });
                const resData = await res.json();
                if (res.ok) {
                    hideAddTargetModal();
                    addTargetForm.reset();
                    loadTargets();
                    alert(`Target "${name}" successfully registered! Reachable: ${resData.is_reachable ? 'YES' : 'NO'}`);
                } else {
                    alert(`Target registration failed: ${resData.detail}`);
                }
            } catch (err) {
                alert(`Error adding target: ${err.message}`);
            }
        });
    }
}

// ----------------------------------------------------
// 7. LIVE VERIFICATION CONSOLE SSE CONTROLLER
// ----------------------------------------------------
let consoleEventSource = null;
let autoScrollEnabled = true;

function openLiveConsole(findingId, toolName, targetUrl, method, param) {
    const modal = document.getElementById("live-console-modal");
    if (!modal) return;
    modal.style.display = "flex";

    document.getElementById("console-finding-id").textContent = findingId;
    document.getElementById("console-tool-badge").textContent = toolName || "Security Tool";
    document.getElementById("console-target-url").textContent = targetUrl || "-";
    document.getElementById("console-http-method").textContent = method || "POST";
    document.getElementById("console-param").textContent = param || "q";

    const statusInd = document.getElementById("console-status-indicator");
    statusInd.className = "console-status running";
    statusInd.innerHTML = `<span class="pulse-dot"></span> RUNNING`;

    const banner = document.getElementById("console-verdict-banner");
    banner.style.display = "none";

    const body = document.getElementById("console-terminal-body");
    body.innerHTML = `<div class="terminal-welcome">[SYSTEM] Connected to Live Verification SSE Stream for ${findingId}...</div>`;

    if (consoleEventSource) {
        consoleEventSource.close();
    }

    consoleEventSource = new EventSource(`${API_BASE}/verification/stream/${findingId}`);

    consoleEventSource.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            if (data.level === "PING") return;
            appendConsoleLog(data);
        } catch (e) {
            console.error("SSE parse error:", e);
        }
    };

    consoleEventSource.onerror = (err) => {
        console.log("SSE Connection closed or completed.");
        if (consoleEventSource) {
            consoleEventSource.close();
            consoleEventSource = null;
        }
    };
}

function appendConsoleLog(data) {
    const body = document.getElementById("console-terminal-body");
    if (!body) return;

    const timestamp = data.timestamp || new Date().toLocaleTimeString();
    const stage = (data.stage || "INFO").toLowerCase();
    const msg = data.message || "";

    const lineDiv = document.createElement("div");
    lineDiv.className = "terminal-line";

    lineDiv.innerHTML = `
        <span class="t-time">[${timestamp}]</span>
        <span class="t-badge ${stage}">${stage.toUpperCase()}</span>
        <span class="t-msg">${escapeHtml(msg)}</span>
    `;
    body.appendChild(lineDiv);

    // If payload is present, render payload block. Title/styling depends on
    // stage: a "PAYLOAD" event fires on every ATTEMPT (sent, not yet
    // matched against anything) -- labeling every one of those "DISCOVERED"
    // read as if each attempted payload was a confirmed vulnerability, which
    // is exactly backwards when the tool goes on to correctly verdict
    // FALSE_POSITIVE after none of them matched. Only "EVIDENCE" events
    // (an actual signature/response match) are real discoveries.
    if (data.payload) {
        const isEvidence = stage === "evidence";
        const pBlock = document.createElement("div");
        pBlock.className = `terminal-block${isEvidence ? " evidence-block" : ""}`;
        pBlock.innerHTML = `
            <div class="block-title">${isEvidence ? "🎯 VULNERABILITY CONFIRMED" : "⚡ PAYLOAD SENT (attempt, not yet a match)"}</div>
            <div class="block-content">${escapeHtml(data.payload)}</div>
        `;
        body.appendChild(pBlock);
    }

    // If request info is present, render request block
    if (data.request && typeof data.request === "object") {
        const reqStr = `${data.request.method || "POST"} ${data.request.url || ""}\nHeaders: ${JSON.stringify(data.request.headers || {}, null, 2)}\nBody: ${JSON.stringify(data.request.body || {}, null, 2)}`;
        const rBlock = document.createElement("div");
        rBlock.className = "terminal-block req-block";
        rBlock.innerHTML = `
            <div class="block-title">🌐 OUTGOING VERIFICATION REQUEST</div>
            <div class="block-content">${escapeHtml(reqStr)}</div>
        `;
        body.appendChild(rBlock);
    }

    // If verdict is published
    if (data.verdict || stage === "completed") {
        const statusInd = document.getElementById("console-status-indicator");
        statusInd.className = "console-status completed";
        statusInd.innerHTML = `✓ COMPLETED`;

        if (data.verdict) {
            const banner = document.getElementById("console-verdict-banner");
            banner.style.display = "block";
            const txt = document.getElementById("console-verdict-text");
            txt.textContent = data.verdict;
            if (data.verdict === "TRUE_POSITIVE") txt.className = "text-success";
            else if (data.verdict === "FALSE_POSITIVE") txt.className = "text-danger";
            else txt.className = "text-warning";
        }
    }

    // Keep a blinking cursor pinned to the last line while the exploit
    // attempt is live -- reinforces "this is happening right now," not a
    // static log dump. Removed once the verdict lands.
    const existingCursor = body.querySelector(".terminal-cursor");
    if (existingCursor) existingCursor.remove();
    if (!(data.verdict || stage === "completed")) {
        const cursor = document.createElement("span");
        cursor.className = "terminal-cursor";
        lineDiv.querySelector(".t-msg").appendChild(cursor);
    }

    if (autoScrollEnabled) {
        body.scrollTop = body.scrollHeight;
    }
}

function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

// ----------------------------------------------------
// 8. TARGET MANAGEMENT CONTROLLER
// ----------------------------------------------------
async function loadTargets() {
    try {
        const response = await fetch(`${API_BASE}/targets`);
        const targets = await response.json();

        const container = document.getElementById("targets-grid-container");
        if (!container) return;
        container.innerHTML = "";

        if (targets.length === 0) {
            container.innerHTML = `
                <div style="grid-column: 1/-1; text-align: center; padding: 40px; background: var(--bg-card); border: 1px solid var(--border-color); border-radius: var(--border-radius);">
                    <p class="text-muted">No targets registered yet. Click "+ Add Target" to add your first authorized testing environment.</p>
                </div>
            `;
            return;
        }

        const selectedRes = await fetch(`${API_BASE}/targets/selected/current`);
        const selectedData = await selectedRes.json();
        const selectedId = selectedData.target ? selectedData.target.target_id : null;

        targets.forEach(tgt => {
            const isCurrent = tgt.target_id === selectedId;
            const reachBadge = tgt.is_reachable
                ? `<span class="badge badge-success">🟢 Reachable</span>`
                : `<span class="badge badge-danger">🔴 Unreachable</span>`;

            const typeBadge = tgt.target_type === "REMOTE"
                ? `<span class="badge badge-warning">🌐 REMOTE</span>`
                : `<span class="badge badge-success">💻 LOCAL</span>`;

            const card = document.createElement("div");
            card.className = "tool-card";
            if (isCurrent) {
                card.style.borderColor = "#38bdf8";
                card.style.boxShadow = "0 0 15px rgba(56, 189, 248, 0.2)";
            }

            card.innerHTML = `
                <div class="tool-card-header">
                    <div class="tool-logo">${tgt.target_type === 'REMOTE' ? '🌐' : '🎯'}</div>
                    <div style="flex:1;">
                        <h3 style="margin:0; font-size:16px;">${escapeHtml(tgt.name)}</h3>
                        <div style="display:flex; gap:8px; margin-top:4px;">
                            ${typeBadge}
                            ${reachBadge}
                            ${tgt.authorization_confirmed ? '<span class="badge badge-muted">✓ Authorized</span>' : ''}
                        </div>
                    </div>
                </div>
                <div style="margin: 12px 0;">
                    <span class="code-span" style="font-size:13px; word-break:break-all;">${escapeHtml(tgt.url)}</span>
                </div>
                <div class="tool-meta" style="margin-bottom: 14px;">
                    <span>ID: <strong>${tgt.target_id}</strong></span>
                    <span>Checked: <strong>${tgt.last_checked_at ? new Date(tgt.last_checked_at).toLocaleTimeString() : 'N/A'}</strong></span>
                </div>
                <div style="margin-bottom: 12px;">
                    <label class="text-muted" style="font-size:11px; display:block; margin-bottom:4px;">Scan Mode (applies to every verification against this target)</label>
                    <select class="form-select form-select-sm" style="width:100%;" onchange="setTargetScanMode('${tgt.target_id}', this.value)">
                        ${["SAFE", "INTRUSIVE", "CHECKING", "CUSTOM"].map(m =>
                            `<option value="${m}" ${((tgt.scan_mode || "SAFE") === m) ? "selected" : ""}>${m}</option>`
                        ).join("")}
                    </select>
                </div>
                <div style="display:flex; gap:8px; justify-content:space-between;">
                    <button class="btn btn-sm ${isCurrent ? 'btn-success' : 'btn-outline'}" onclick="selectTargetContext('${tgt.target_id}')">
                        ${isCurrent ? '✓ Active Target' : 'Select Target'}
                    </button>
                    <div style="display:flex; gap:6px;">
                        <button class="btn btn-sm btn-outline" onclick="checkTargetReachability('${tgt.target_id}')">🔄 Probe</button>
                        <button class="btn btn-sm btn-danger-outline" onclick="deleteTargetContext('${tgt.target_id}')">🗑️</button>
                    </div>
                </div>
            `;
            container.appendChild(card);
        });

        loadActiveTarget();
    } catch (e) {
        console.error("Error loading targets:", e);
    }
}

async function setTargetScanMode(targetId, scanMode) {
    // Global scan-mode selector (spec §4): Safe/Intrusive/Checking/Custom,
    // engagement-level default for every verification against this target.
    try {
        let body = { scan_mode: scanMode };
        if (scanMode === "CUSTOM") {
            const technique = prompt("Custom technique code (e.g. BEUSTQ):", "BEUSTQ") || "BEUSTQ";
            const level = parseInt(prompt("Custom level (1-5):", "3") || "3", 10);
            const risk = parseInt(prompt("Custom risk (1-3):", "2") || "2", 10);
            body.custom_scan_profile = { technique, level, risk };
        }
        const res = await fetch(`${API_BASE}/targets/${targetId}/scan-mode`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body)
        });
        if (!res.ok) {
            const err = await res.json().catch(() => ({}));
            throw new Error(err.detail || `HTTP ${res.status}`);
        }
        loadTargets();
    } catch (e) {
        console.error("Error setting target scan mode:", e);
        alert(`Failed to set scan mode: ${e.message}`);
        loadTargets();
    }
}

async function loadActiveTarget() {
    try {
        const response = await fetch(`${API_BASE}/targets/selected/current`);
        const data = await response.json();
        if (data.target) {
            const tgt = data.target;
            const nameEl = document.getElementById("active-target-name");
            const urlEl = document.getElementById("active-target-url");
            const typeEl = document.getElementById("active-target-type");
            if (nameEl) nameEl.textContent = tgt.name;
            if (urlEl) urlEl.textContent = tgt.url;
            if (typeEl) {
                typeEl.textContent = tgt.target_type;
                typeEl.className = (tgt.target_type === "REMOTE" || tgt.target_type === "NONE") ? "badge badge-warning" : "badge badge-success";
            }
        }
    } catch (e) {
        console.error("Error loading active target:", e);
    }
}

async function selectTargetContext(targetId) {
    try {
        const res = await fetch(`${API_BASE}/targets/select`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target_id: targetId })
        });
        if (res.ok) {
            loadTargets();
        }
    } catch (e) {
        alert("Failed to select target context: " + e.message);
    }
}

async function checkTargetReachability(targetId) {
    try {
        const res = await fetch(`${API_BASE}/targets/${targetId}/check-reachability`, { method: "POST" });
        if (res.ok) {
            loadTargets();
        }
    } catch (e) {
        alert("Reachability probe failed: " + e.message);
    }
}

async function deleteTargetContext(targetId) {
    if (!confirm(`Are you sure you want to delete target ${targetId}?`)) return;
    try {
        const res = await fetch(`${API_BASE}/targets/${targetId}`, { method: "DELETE" });
        if (res.ok) {
            loadTargets();
        }
    } catch (e) {
        alert("Failed to delete target: " + e.message);
    }
}

function openAddTargetModal() {
    const modal = document.getElementById("add-target-modal");
    if (modal) modal.style.display = "flex";
}

function hideAddTargetModal() {
    const modal = document.getElementById("add-target-modal");
    if (modal) modal.style.display = "none";
}

async function submitAddTargetForm(e) {
    if (e && e.preventDefault) e.preventDefault();
    const name = document.getElementById("target-input-name").value;
    let url = document.getElementById("target-input-url").value;
    const target_type = document.getElementById("target-input-type").value;
    const authorization_confirmed = document.getElementById("target-input-auth").checked;

    if (!name || !name.trim()) {
        alert("Please enter a target name.");
        return;
    }
    if (!url || !url.trim()) {
        alert("Please enter a target URL.");
        return;
    }

    url = url.trim();
    if (!url.startsWith("http://") && !url.startsWith("https://")) {
        url = "http://" + url;
    }

    const submitBtn = document.querySelector("#add-target-form button[type='submit']");
    if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "⏳ Saving & Probing...";
    }

    try {
        const res = await fetch(`${API_BASE}/targets`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                name: name.trim(),
                url: url,
                target_type,
                authorization_confirmed
            })
        });
        const resData = await res.json();
        if (res.ok) {
            hideAddTargetModal();
            const form = document.getElementById("add-target-form");
            if (form) form.reset();
            loadTargets();
            alert(`Target "${name}" successfully registered! Reachable: ${resData.is_reachable ? 'YES' : 'NO'}`);
        } else {
            alert(`Target registration failed: ${resData.detail}`);
        }
    } catch (err) {
        alert(`Error adding target: ${err.message}`);
    } finally {
        if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = "Save & Probe Reachability";
        }
    }
}

async function clearAllFindings() {
    if (confirm("Are you sure you want to clear all findings from the database?")) {
        try {
            const res = await fetch(`${API_BASE}/findings`, { method: "DELETE" });
            if (res.ok) {
                currentFindingId = null;
                alert("All findings cleared from database.");
                loadFindings();
                loadDashboard();
            } else {
                alert("Failed to clear findings.");
            }
        } catch (err) {
            alert(`Error clearing findings: ${err.message}`);
        }
    }
}

// ----------------------------------------------------
// SCANNER SCORECARD CONTROLLER (hackathon novelty #2)
// ----------------------------------------------------
async function loadScorecard() {
    try {
        const res = await fetch(`${API_BASE}/results/scorecard`);
        const data = await res.json();

        const fmtRate = (r) => (r === null || r === undefined) ? "N/A" : `${r}%`;

        const scannerBody = document.getElementById("scorecard-scanner-body");
        scannerBody.innerHTML = Object.entries(data.by_scanner || {}).map(([scanner, v]) => `
            <tr>
                <td>${escapeHtml(scanner)}</td>
                <td>${v.total}</td>
                <td>${v.verified}</td>
                <td class="text-success">${v.true_positive}</td>
                <td class="text-danger">${v.false_positive}</td>
                <td class="text-warning">${v.unverifiable}</td>
                <td><strong>${fmtRate(v.false_positive_rate)}</strong></td>
            </tr>
        `).join("") || `<tr><td colspan="7" class="text-muted">No verified findings yet.</td></tr>`;

        const toolBody = document.getElementById("scorecard-tool-body");
        toolBody.innerHTML = Object.entries(data.by_verifier_tool || {}).map(([tool, v]) => `
            <tr>
                <td>${escapeHtml(tool)}</td>
                <td>${v.total}</td>
                <td>${v.verified}</td>
                <td class="text-success">${v.true_positive}</td>
                <td class="text-danger">${v.false_positive}</td>
                <td class="text-warning">${v.unverifiable}</td>
                <td><strong>${fmtRate(v.false_positive_rate)}</strong></td>
            </tr>
        `).join("") || `<tr><td colspan="7" class="text-muted">No verified findings yet.</td></tr>`;

        const crossBody = document.getElementById("scorecard-cross-body");
        crossBody.innerHTML = (data.by_scanner_and_vulnerability_type || []).map(v => `
            <tr>
                <td>${escapeHtml(v.scanner)}</td>
                <td>${escapeHtml(v.vulnerability_type)}</td>
                <td>${v.total}</td>
                <td class="text-success">${v.true_positive}</td>
                <td class="text-danger">${v.false_positive}</td>
                <td class="text-warning">${v.unverifiable}</td>
                <td><strong>${fmtRate(v.false_positive_rate)}</strong></td>
            </tr>
        `).join("") || `<tr><td colspan="7" class="text-muted">No findings yet.</td></tr>`;
    } catch (err) {
        console.error("Error loading scorecard:", err);
    }
}

// ----------------------------------------------------
// PRIVACY / REDACTION AUDIT LOG CONTROLLER (hackathon novelty #3)
// ----------------------------------------------------
async function loadPrivacyAudit() {
    try {
        const res = await fetch(`${API_BASE}/privacy/audit`);
        const entries = await res.json();
        const body = document.getElementById("privacy-audit-body");

        if (!entries.length) {
            body.innerHTML = `<tr><td colspan="5" class="text-muted">No LLM calls have been made yet -- run a verification to populate this log.</td></tr>`;
            return;
        }

        body.innerHTML = entries.map(e => `
            <tr>
                <td>${escapeHtml(e.finding_id)}</td>
                <td>${escapeHtml(e.vulnerability_type) || "N/A"}</td>
                <td>${escapeHtml(e.source)} <span class="badge badge-muted">${escapeHtml(e.provider) || "none"}</span></td>
                <td>${e.created_at ? new Date(e.created_at).toLocaleString() : "N/A"}</td>
                <td><button class="btn btn-secondary btn-sm" onclick="viewPrivacyAuditDetail('${escapeHtml(e.finding_id)}')">View Payload</button></td>
            </tr>
        `).join("");
    } catch (err) {
        console.error("Error loading privacy audit log:", err);
    }
}

async function viewPrivacyAuditDetail(findingId) {
    try {
        const res = await fetch(`${API_BASE}/privacy/audit/${findingId}`);
        const entries = await res.json();
        const card = document.getElementById("privacy-detail-card");
        const pre = document.getElementById("privacy-detail-json");
        card.style.display = "block";
        pre.textContent = JSON.stringify(entries, null, 2);
        card.scrollIntoView({ behavior: "smooth" });
    } catch (err) {
        alert(`Error loading audit detail: ${err.message}`);
    }
}

window.viewPrivacyAuditDetail = viewPrivacyAuditDetail;
window.openAddTargetModal = openAddTargetModal;
window.hideAddTargetModal = hideAddTargetModal;
window.submitAddTargetForm = submitAddTargetForm;
window.showFindingDetails = showFindingDetails;
window.selectTargetContext = selectTargetContext;
window.checkTargetReachability = checkTargetReachability;
window.deleteTargetContext = deleteTargetContext;
window.clearAllFindings = clearAllFindings;
