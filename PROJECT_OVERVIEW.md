# Odin — Automated False-Positive Detection & Verification System

## 1. What this is, in one paragraph

Odin takes raw vulnerability findings from web application scanners (OWASP ZAP, Burp Suite) — which are notoriously noisy, often reporting 60–90% false positives — and independently re-verifies each one by actually attempting the attack against the live target with real security tools (SQLMap, Dalfox, Wapiti, and a custom-built verifier called Loxs). A deterministic, YAML-driven rule engine turns that tool evidence into a verdict (`TRUE_POSITIVE`, `FALSE_POSITIVE`, or `UNVERIFIABLE`), and only after the verdict is already locked in does a local LLM (Ollama, running entirely on the user's machine) write a human-readable explanation of *why*. The LLM never gets a vote on the verdict — it explains a decision that has already been made by code.

The problem this solves: a security team staring at a scanner report with 200 "Critical" findings has no way to know which ones are real without manually re-testing each one by hand. Odin automates that re-testing and hands back a report where every remaining finding has already been proven exploitable by an actual tool run against the actual target, with the audit trail attached.

## 2. Core architectural principle

> **Tools verify → Rule Engine decides → LLM explains.**

This single sentence governs almost every design decision in the codebase and is worth stating explicitly because it's the thing that makes the system trustworthy rather than "another AI wrapper":

- **Tools verify**: SQLMap, Dalfox, Wapiti, and Loxs are the only components that ever touch the live target. They produce structured evidence (did a boolean-blind SQL injection reproduce, did a script tag execute in a real DOM, did a CSRF token get rejected, etc.).
- **Rule Engine decides**: A deterministic, first-match-wins YAML rule set (no LLM, no randomness) reads that evidence and outputs one of three verdicts. Given the same evidence twice, it produces the same verdict twice — it is fully reproducible and auditable by reading the YAML file, not by trusting a black box.
- **LLM explains**: Only after the verdict exists does a local model write a plain-English explanation of it, explicitly constrained (in the prompt) to never contradict or alter the verdict it's describing. A separate, independent "second opinion" LLM pass (the Discrepancy Detector, see §7) is allowed to *disagree* with the rule engine, but even then it can only flag the finding for human review (`needs_review = true`) — it cannot change the verdict itself.

This separation is what makes the tool's false-positive-reduction claim defensible under scrutiny: nobody has to trust an AI's judgment about whether a SQL injection is real, because the AI never makes that judgment.

## 3. High-level architecture

```
Scanner export (ZAP/Burp XML or JSON)
        │
        ▼
  Ingestion Parsers  (app/ingestion/) ──► Normalizer ──► FindingModel (DB)
        │  (auto-detects Burp XML / ZAP XML / ZAP-JSON / freeform text)
        ▼
  Verification Orchestrator (app/orchestration/)
        │  - scope/allowlist check (app/harness/scope_policy.py)
        │  - execution-mode + policy check (app/harness/execution_policy.py)
        │  - target alive-check + container auto-recovery
        │  - routes to the right Verifier by vulnerability_type
        ▼
  Verifier (per vuln class, app/verification/verifiers/)
        │  - binds the scanner's claimed parameter to a live request
        │  - calls its Adapter (app/adapters/ → app/hubs/)
        ▼
  Adapter/Hub  (SQLMap REST API / Dalfox binary / Wapiti binary / Loxs native)
        │  - executes the real attack against the real target
        │  - streams live subprocess output over SSE as it runs
        ▼
  Evidence dict  (structured: target_reachable, vulnerability_detected, ...)
        ▼
  Rule Engine (app/classification/rule_engine.py + rules/*.yaml)
        │  - deterministic verdict: TRUE_POSITIVE / FALSE_POSITIVE / UNVERIFIABLE
        ▼
  Evidence Report Generator (app/reporting/)
        │  - reason codes, evidence indicators, OWASP/CWE tags (static lookup)
        ▼
  AI layer (app/ai/, local Ollama by default)
        │  - Report Explainer: writes prose explanation of the locked verdict
        │  - Discrepancy Detector: independent second opinion, flags disagreement
        │  - (optional) Payload Mutator: LLM-suggested tamper scripts, opt-in
        ▼
  VerificationResultModel (DB) ──► FastAPI JSON API ──► Dashboard UI
```

## 4. Tech stack, and why each piece was chosen

| Layer | Technology | Why this, specifically |
|---|---|---|
| Backend framework | **FastAPI** | Async-native (needed for SSE streaming and the concurrent verification queue), automatic OpenAPI schema from Pydantic models, and fast enough to not be the bottleneck — the bottleneck is always the external tool subprocess, never the web layer. |
| ORM / persistence | **SQLAlchemy + SQLite** | SQLite because this is a lab/engagement tool meant to run on a single analyst's machine or a single CI job, not a multi-tenant SaaS — zero external DB dependency to stand up. SQLAlchemy so the schema is portable to Postgres later without a rewrite if that ever becomes necessary. |
| Schema validation | **Pydantic** | FastAPI's native validation layer; also used for the scan-mode PATCH schema and verification-options schema. |
| SQL injection verification | **SQLMap**, run via its bundled REST API server (`sqlmap-api` container) | SQLMap is the de facto standard SQLi tool — reimplementing its detection techniques would be strictly worse than driving the real thing. The REST API (not shelling out to the CLI) gives structured JSON status/results instead of having to scrape terminal output. |
| XSS verification | **Dalfox** (Go binary) | Purpose-built for exactly this: parameter-aware reflected/DOM XSS confirmation with real payload-execution proof, faster and more precise than a general scanner. |
| CSRF verification | **Wapiti** (optional binary) + a direct token-omission/token-tamper probe as the primary technique | Wapiti when available; otherwise Odin does its own token-omission and token-modification requests and checks whether the target actually rejects them — CSRF confirmation doesn't strictly need a specialized tool, just a correct pair of requests. |
| LFI / Open Redirect / CRLF Injection / SQLi+XSS corroboration | **Loxs** — a **native Python reimplementation**, not a subprocess wrapper (`app/hubs/_loxs_impl.py`) | See §6 (Novelty #1) for the full reasoning; short version: the reference `loxs.py` tool is an interactive CLI with no flag interface, so wrapping it as a subprocess would mean scripting stdin against an undocumented prompt sequence — a live-demo failure surface. The five detection techniques were extracted and reimplemented as plain function calls returning the same structured evidence shape the other adapters use. |
| Browser automation (XSS DOM proof + PoC screenshots) | **Selenium + headless Chromium**, via `webdriver-manager` with a system-chromedriver fallback | A `<script>alert()</script>` payload reflected in a response is not proof it executes — only a real browser DOM firing a real `alert()` proves that. Selenium is the standard for this; headless Chromium is bundled directly into the Docker image (`apt install chromium chromium-driver`) so this works fully offline in the containerized deployment, not just on a dev machine with Chrome already installed. |
| Rule engine | **Hand-rolled deterministic engine, YAML-configured** (`app/classification/rule_engine.py` + `app/classification/rules/*.yaml`) | Explicitly *not* a decision tree learned from data and *not* an LLM — the entire point is that the verdict logic is auditable by reading a YAML file, first-match-wins, same input → same output, every time. One YAML file per vulnerability class (`sqli_rules.yaml`, `xss_rules.yaml`, `csrf_rules.yaml`, `lfi_rules.yaml`, `open_redirect_rules.yaml`, `crlf_rules.yaml`). |
| Local LLM | **Ollama**, default model `qwen2.5:7b-instruct`, fully local | Zero-exfiltration by design (see §7, Novelty #3) — sensitive target evidence never has to leave the analyst's network to get an AI explanation. Gemini (`google-generativeai`) is kept only as an optional legacy fallback behind an explicit config flag, never the default. |
| Live streaming | **Server-Sent Events (SSE)** over a custom `LiveConsoleManager` singleton, plus a threaded `stream_subprocess_sync()` helper that buffers subprocess stdout/stderr into ~300ms flushes | SSE rather than WebSockets because the data flow is strictly one-directional (server → browser) and SSE needs no extra client library, reconnects automatically, and works over plain HTTP. |
| Async orchestration | **`asyncio` + a bounded worker-pool `VerificationQueue`** with per-`(target_host, vulnerability_type)` semaphores | Serializes requests against any single target/vuln-class pair (so the tool doesn't hammer one target with concurrent SQLMap + Dalfox runs and get itself rate-limited or crash the container) while still parallelizing across different targets and vuln classes. |
| Containerized targets | **Docker Compose**: OWASP Juice Shop, DVWA, the bundled `sqlmap-api` service, and the Odin app itself | Two genuinely different, well-known intentionally-vulnerable apps so verification logic gets exercised against more than one backend stack (Juice Shop is a modern Node/Angular SPA; DVWA is classic PHP) — this matters because a verifier that only works against one app's response shape isn't actually validated. |
| Frontend | **Vanilla HTML/CSS/JS** — no framework, no build step | A deliberate choice for a project this size: FastAPI already serves static files directly, so there's zero build tooling, zero `node_modules`, and the entire UI is auditable in three files (`index.html`, `app.js`, `styles.css`). The CSS uses modern native features (CSS Grid with named `grid-template-areas`, `@container` queries, `:has()`, OKLCH color space, the View Transitions API) precisely because none of them need a framework or transpiler to work in a current browser. |

## 5. Vulnerability classes covered

| Class | Verifier tool | Verdict source |
|---|---|---|
| SQL Injection | SQLMap (LITE/FULL/AUTO-escalate profiles) | Boolean/time/UNION-based injection confirmation |
| Cross-Site Scripting (XSS) | Dalfox | Confirmed payload reflection + (optionally) real DOM execution via Selenium |
| CSRF | Wapiti, or direct token-omission/tamper probing | Whether the target actually rejects a request with a missing/modified anti-CSRF token |
| Local File Inclusion (LFI) / Path Traversal | Loxs (native) | Regex match against known-file signatures (e.g. `/etc/passwd`, `win.ini`) in the response body across 6 traversal payload variants |
| Open Redirect | Loxs (native) | Raw `Location` header inspection *without following the redirect* — proves the vulnerability with zero live traffic sent to any third party |
| CRLF Injection / HTTP Response Splitting | Loxs (native) | Regex match for injected header/cookie markers across 4 payload variants (including a Unicode-encoded CRLF WAF-bypass variant) |

## 6. The six hackathon novelties, and the impact each one has

### Novelty 1 — Cross-verifier corroboration scoring
**What:** Once a *primary* verifier (SQLMap for SQLi, Dalfox for XSS) has already independently reached `TRUE_POSITIVE`, Loxs runs a second, completely independent check — time-based blind SQLi timing analysis, or a Selenium `alert()`-triggered real DOM execution check — using a different technique against the same finding. If both agree, confidence is bumped to `"Certain"` and the UI/report surfaces "Confirmed independently by SQLMap AND Loxs."
**Why it matters:** Two independent tools using two different techniques agreeing is categorically stronger evidence than one tool's opinion — this is the same principle as requiring two independent lab tests to agree before a medical diagnosis is finalized. Crucially, Loxs is **never** allowed to be the *sole* source of a `TRUE_POSITIVE` verdict — it only corroborates a verdict that already exists, which keeps it inside the "Tools verify → Rule Engine decides" boundary rather than becoming a second, uncoordinated decision-maker.
**Impact:** Gives analysts a visible confidence tier above "verified" for the findings that matter most, without adding any new failure mode — corroboration failing to agree never downgrades a verdict, it's purely additive signal.

### Novelty 2 — Scanner scorecard
**What:** `GET /api/results/scorecard` aggregates every verification result by *source scanner* (ZAP vs. Burp) and by *verifier tool* (SQLMap/Dalfox/Wapiti/Loxs), computing a false-positive rate for each, plus a scanner × vulnerability-type cross-table.
**Why it matters:** Not all scanners are equally noisy, and not all scanners are equally noisy for every vulnerability class — a team paying for two scanner licenses can now see, with real numbers, that (for example) "Scanner A's XSS findings are 80% false positives but its SQLi findings are 95% accurate," which is an actionable procurement/tuning insight that a single aggregate false-positive-reduction number can't provide.
**Impact:** Turns Odin from a one-off report generator into a longitudinal instrument for scanner quality — the data compounds in usefulness the longer the tool is run against a given scanner's output.

### Novelty 3 — Redaction/privacy audit log ("what the AI saw")
**What:** Every payload actually sent to the LLM (for either the explanation pass or the discrepancy second-opinion pass) is redacted with the exact same secret-scrubbing sanitizer already used for the live console SSE stream (`sanitize_data()` — one implementation, two call sites), then persisted to a new `privacy_audit_logs` table. `GET /api/privacy/audit` and `/audit/{finding_id}` expose the literal redacted JSON that left the process, with a dedicated UI page to inspect it per finding.
**Why it matters:** "We don't leak your secrets to the AI" is a claim every AI-security tool makes and almost none can prove. Because Ollama runs locally by default, nothing leaves the machine at all in the common case — but this feature makes that verifiable even when Gemini is used as the fallback provider, by showing exactly what was redacted and sent, rather than asking the user to just trust the README.
**Impact:** Converts a marketing claim into an auditable artifact — directly relevant for any security team with contractual or regulatory constraints on what a third-party API is allowed to see.

### Novelty 4 — PoC replay + screenshot capture for confirmed XSS
**What:** When an XSS finding is confirmed and the Selenium corroboration session (Novelty 1) is already open, a screenshot is captured from the same browser session at the moment the injected `alert()` fires, saved under `EVIDENCE_SCREENSHOT_DIR`, and served back through the finding's Evidence tab.
**Why it matters:** A report line reading "XSS confirmed" is an assertion; a screenshot of the actual browser having executed the actual payload against the actual target is evidence a non-technical stakeholder can look at and immediately understand — this is standard practice in real penetration-test deliverables and was previously entirely absent from the automated pipeline.
**Impact:** One Selenium browser launch does double duty (corroboration *and* screenshot) rather than paying the cost twice — a small but deliberate engineering choice that keeps the added feature cheap.

### Novelty 5 — OWASP/CWE auto-tagging
**What:** A static, no-LLM lookup table (`OWASP_CWE_MAP` in `app/reporting/evidence_report_generator.py`) maps each of the six internal vulnerability-type values to its OWASP Top 10 (2021) category and CWE ID(s), attached to every verification report as `owasp_cwe_tags`.
**Why it matters:** Compliance and remediation-prioritization workflows are almost always organized around OWASP/CWE taxonomy, not around a tool's internal type names. This is deliberately a plain dict lookup rather than an LLM call — there is nothing probabilistic about "SQL Injection is CWE-89," so spending an LLM call on it would only add latency and a new failure mode for zero benefit. It's the same "use the right tool for the job" philosophy as the rule engine itself.
**Impact:** Every verified finding is now immediately consumable by whatever GRC/compliance tooling a team already has, with zero additional analyst effort.

### Novelty 6 — Small-local-model prompt tuning
**What:** Both LLM call sites (`report_explainer.py`, `discrepancy_detector.py`) were rewritten with shorter, flatter instruction blocks, an explicit worked few-shot example embedded directly in the prompt, a reduced word budget, and reject/retry logic on malformed or suspiciously short completions.
**Why it matters:** A 7B (or smaller) instruction-tuned local model reliably follows *fewer, flatter* instructions with a concrete example far better than it follows a long paragraph of prose constraints — the same prompting techniques that work well against a frontier hosted model actively hurt reliability at this scale. This was discovered directly from this project's own operating constraint: the whole point of defaulting to a local model is running without a GPU-cluster-hosted LLM, which means the prompt engineering has to be honest about what a consumer-grade local model can actually hold in its effective context.
**Impact:** Fewer malformed-JSON retries, fewer silent fallbacks to the deterministic-only explanation, and more consistent explanation quality — directly improving the reliability of the one place in the pipeline where output isn't fully deterministic by construction.

## 7. Trust and safety mechanisms (not novelties, but load-bearing)

- **Scope/allowlist enforcement** (`app/harness/scope_policy.py`): a target must match an explicit allowlist before any live request is ever sent — prevents accidentally attacking something outside the authorized lab environment.
- **Execution policy gating** (`app/harness/execution_policy.py`): vulnerability type must be supported, tool must be on an approved list, request complexity is capped, and the app must be in `CONTROLLED_LAB` execution mode.
- **Target alive-check before dispatch** (`app/harness/target_health.py`): a cheap liveness probe runs before committing to a full tool timeout, so a dead target fails fast instead of burning minutes per finding.
- **Container auto-recovery** (`app/harness/container_recovery.py`): on a recoverable error (timeout, connection refused, etc.), the relevant docker-compose service is restarted and the verification is retried exactly once — bounded so a genuinely dead target can't loop forever.
- **Discrepancy detection** (`app/ai/discrepancy_detector.py`): an independent LLM pass is shown *only the raw evidence* (never the rule engine's verdict or matched rule ID), reaches its own verdict, and is diffed against the deterministic result. Disagreement sets `needs_review = true` — it flags for a human, it never overrides `status`.
- **Global scan-mode selector**: each target can be set to Safe / Intrusive / Checking / Custom, which maps to tool intensity profiles (or skips exploitation entirely in Checking mode) — lets an operator dial risk up or down per engagement.
- **Root-cause correlation** (`app/ai/finding_analyzer.py::correlate_root_causes`): deterministically clusters findings that share the same URL path + parameter across different vulnerability classes (e.g. one unsanitized field flagged as both SQLi and XSS is one bug, not two); the LLM only narrates a one-line hypothesis on top of an already-formed cluster, never decides the grouping.

## 8. Data model (the shapes everything else is built around)

- **`FindingModel`** — the raw, as-ingested scanner finding: `finding_id`, `scanner`, `vulnerability_type`, `title`, `severity`, `confidence`, `url`, `method`, `parameter`, `headers`, `cookies`, `body`, `evidence`, `raw_finding`.
- **`VerificationResultModel`** — the outcome after re-testing: `status` (`TRUE_POSITIVE`/`FALSE_POSITIVE`/`UNVERIFIABLE`), `verifier`, `tool_used`, `evidence`, `confidence`, `reason`, `execution_time`, `raw_tool_log` (the streamed subprocess output), `verification_report` (structured explanation object with reason codes, OWASP/CWE tags, evidence indicators), `ai_explanation`, `needs_review`, `discrepancy`.
- **`PrivacyAuditLogModel`** — the redacted payload actually sent to the LLM per finding, per call site.

## 9. API surface (selected)

| Endpoint | Purpose |
|---|---|
| `POST /api/findings/upload` | Ingest a ZAP/Burp export or freeform text (auto-detects format) |
| `POST /api/verification/verify/{id}` | Re-verify a single finding synchronously |
| `POST /api/verification/verify-all` | Queue every pending finding for bulk async verification |
| `GET /api/verification/stream/{id}` | SSE live console stream of the verification-in-progress |
| `GET /api/results/stats` | Dashboard aggregate stats |
| `GET /api/results/scorecard` | Scanner/tool false-positive-rate breakdown (Novelty 2) |
| `GET /api/results/precision-recall` | Precision/recall against a labeled dataset (`scripts/precision_recall.py`) |
| `GET /api/findings/analysis/root-cause-clusters` | Deterministic cross-vuln-type clustering |
| `GET /api/privacy/audit` / `/audit/{id}` | The zero-exfiltration audit trail (Novelty 3) |
| `PATCH /api/targets/{id}/scan-mode` | Set a target's Safe/Intrusive/Checking/Custom mode |

## 10. What's deliberately out of scope

- **No cloud LLM by default** — Gemini exists in the code only as an explicit opt-in fallback; the zero-exfiltration design point would be meaningless if the default path phoned home.
- **No ML-trained classifier for the verdict** — every verdict is traceable to a specific rule in a specific YAML file, not to weights nobody can inspect.
- **No subprocess wrapping of interactive CLI tools** — `loxs.py`'s detection logic was reimplemented natively rather than shelled out to, specifically to avoid scripting an undocumented interactive prompt sequence as a live-demo failure surface.
- **No framework-based frontend** — the UI is intentionally three plain static files with no build step, favoring auditability and zero dependency risk over componentization.

## 11. Summary of impact

Odin's core value proposition is quantifiable and stated in its own dashboard: a **false-positive reduction rate** — the percentage of scanner-reported findings that get correctly filtered out after live re-verification, before a human analyst ever spends time on them. Everything else in the system — the six novelties, the trust mechanisms, the tech choices — exists in service of making that one number both high (few false positives survive to the report) and trustworthy (every surviving `TRUE_POSITIVE` has a reproducible, auditable, tool-generated evidence trail behind it, not an LLM's opinion).
