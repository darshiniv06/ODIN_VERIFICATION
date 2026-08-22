# ODIN — Automated False-Positive Detection & Verification System

**ODIN** takes raw vulnerability findings from web-application scanners
(OWASP ZAP, Burp Suite, or a flat JSON upload) and independently
re-verifies every single one against the live target — using real
exploitation tools, not heuristics — before classifying it as
`TRUE_POSITIVE`, `FALSE_POSITIVE`, or `UNVERIFIABLE`. No finding is ever
trusted on a scanner's word alone, and no finding requires a human to
manually reproduce it before the verdict can be trusted.

> [!WARNING]
> **Authorized Testing Only**
> ODIN is built for local, authorized security research and evaluation
> against systems you own or are explicitly authorized to test (e.g.
> OWASP Juice Shop, DVWA, in a controlled lab network). It is not a
> general-purpose internet scanner and enforces a target allowlist for
> exactly this reason — see [Scope & Safety](#scope--safety) below.

---

## Table of contents

- [Why this exists](#why-this-exists)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Verifiers](#verifiers)
- [Tech stack](#tech-stack)
- [Getting started](#getting-started)
  - [Option A: Docker Compose (recommended)](#option-a-docker-compose-recommended)
  - [Option B: Local / native setup](#option-b-local--native-setup)
- [Configuration](#configuration)
- [Using ODIN](#using-odin)
- [API reference](#api-reference)
- [Project structure](#project-structure)
- [Testing & ground-truth validation](#testing--ground-truth-validation)
- [Scope & safety](#scope--safety)
- [Novelty highlights](#novelty-highlights)
- [Known limitations / open items](#known-limitations--open-items)
- [Documentation](#documentation)
- [Team](#team)

---

## Why this exists

Vulnerability scanners routinely over-report. A team running ZAP or Burp
against a real application ends up with a findings list that's 40–60%
noise — issues the scanner flagged pattern-matching on a response, not
issues that are actually exploitable. Someone still has to manually
reproduce every single one before it can be trusted, which means security
teams spend more time disproving scanner noise than fixing real
vulnerabilities.

ODIN removes that manual step. Every finding gets re-attacked with the
same class of tool a real penetration tester would use — SQLMap for SQL
injection, Dalfox for XSS, Wapiti (or a native fallback) for CSRF, and a
native Python verifier (Loxs) for LFI, Open Redirect, and CRLF injection —
and only what can be proven exploitable is reported as real.

## How it works

```
Scanner Report → Normalize → Policy Gate → Verification Orchestrator
   → per-vulnerability Verifier (real tool execution)
   → Structured Evidence → Deterministic Rule Engine → Locked Verdict
   → Secret Scrubbing → AI Explanation (non-authoritative)
   → OWASP/CWE Mapping → Report → Dashboard
```

Three design decisions make this trustworthy rather than just automated:

1. **Verdicts come from real exploitation, not scoring.** Every verifier
   in this system calls a real tool binary or REST API — SQLMap's actual
   REST API, Dalfox's actual Go binary, Wapiti's actual CLI — against the
   live target. Nothing is simulated.
2. **The rule engine decides, the AI explains.** A deterministic,
   first-match-wins YAML rule engine (`app/classification/rules/*.yaml`)
   locks every verdict from structured evidence. Only after that verdict
   is locked does a local LLM (Ollama, `qwen2.5:7b-instruct` by default)
   write a plain-English explanation of it — the AI can never change or
   override the verdict it's explaining.
3. **`UNVERIFIABLE` is a first-class outcome, not a failure mode.** If a
   tool crashes mid-scan, the target is unreachable, or evidence is
   genuinely insufficient either way, ODIN says so — it never force-fits
   an uncertain result into a confident TRUE/FALSE_POSITIVE bucket.

## Architecture

Six layers, each independently swappable:

| Layer | Responsibility |
|---|---|
| **1. Ingestion** | Parses Burp XML / ZAP JSON / freeform findings into one normalized schema |
| **2. Normalization & Policy Harness** | Maps to `FindingModel`, enforces the scope/allowlist gate, resolves scan mode, rebuilds the exact request to replay |
| **3. Verification Engine** | Async orchestrator routes each finding to its vulnerability-specific verifier, which calls a real tool and returns structured evidence to the deterministic rule engine |
| **4. AI & Privacy Audit Layer** | Redacts sensitive data before anything reaches the LLM, generates a plain-English explanation, flags AI/rule-engine disagreement for review |
| **5. Evidence & Export** | Maps confirmed findings to OWASP/CWE, generates evidence-backed reports (JSON/HTML/PDF) |
| **6. Dashboard & Analytics UI** | Overview metrics, scanner quality scorecard, live SSE verification console, per-finding deep dive |

See `PROJECT_OVERVIEW.md` for the full architecture writeup and
`PROJECT_STATUS.md` for the complete, dated build/fix history.

## Verifiers

| Verifier | Vulnerability class(es) | Real tool |
|---|---|---|
| `SqliVerifier` | SQL Injection | SQLMap REST API (session-flushed, CSRF-token-aware for login forms, LITE→FULL auto-escalation) |
| `XssVerifier` | Cross-Site Scripting | Dalfox (Go binary) + optional headless-Chrome PoC screenshot |
| `CsrfVerifier` | CSRF | Wapiti CLI (`-m csrf`), or a native cross-origin replay probe when Wapiti isn't installed — same TRUE/FALSE_POSITIVE guarantee either way |
| `LoxsVerifier` | LFI/Path Traversal, Open Redirect, CRLF Injection, **plus** SQLi/XSS corroboration | Native Python — zero external binaries. 5 modes total: 3 primary vulnerability classes, and 2 second-opinion corroboration passes (time-based blind SQLi re-test; real headless-browser `alert()` execution check) used to raise confidence on findings SQLMap/Dalfox already confirmed |

Every verifier returns the same evidence contract regardless of which one
ran — `execution_status`, `vulnerability_detected`, `evidence`/`findings`,
`details`, plus tool-specific fields — which is what lets the rule engine
downstream stay completely vulnerability-agnostic, and what makes adding a
5th verifier (e.g. SSRF, IDOR) a contained change.

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, vanilla JavaScript, SSE (`EventSource`) live console |
| Backend | Python 3, FastAPI, SQLAlchemy, SQLite |
| Verification tools | SQLMap (REST API), Dalfox (Go binary), Wapiti (CLI), Loxs (native Python) |
| Browser automation | Selenium + headless Chromium (XSS PoC screenshots, corroboration) |
| AI / LLM | Ollama (`qwen2.5:7b-instruct`, local, default) — Gemini kept only as an optional non-default fallback |
| Infra | Docker Compose (app + sqlmap-api + DVWA + Juice Shop, isolated network) |

## Getting started

### Option A: Docker Compose (recommended)

This is the path the project is actually built and tested against — it
brings up the app alongside both intentionally-vulnerable lab targets
(DVWA and OWASP Juice Shop) and the SQLMap REST API service, all on one
isolated Docker network.

```bash
git clone <this-repo>
cd false-positive-detection-main
cp .env.example .env      # adjust if needed — defaults work out of the box
docker compose up --build
```

This starts 4 services:

- `aegis-app` — the FastAPI app, on `http://localhost:8000`
- `sqlmap-api` — SQLMap's REST API server, on port `8775`
- `dvwa` — DVWA lab target, on `http://localhost:4280` (default creds
  `admin` / `password`; a named volume persists its DB/session state
  across container recreates)
- `juice-shop` — OWASP Juice Shop lab target, on `http://localhost:3000`

If you're running Ollama locally on the host (not containerized), the app
reaches it via `host.docker.internal:11434` by default — no extra setup
needed as long as `ollama serve` is running with `qwen2.5:7b-instruct`
pulled. To run Ollama in its own container instead, uncomment the `ollama`
service block in `docker-compose.yml` and point `OLLAMA_HOST` at
`http://ollama:11434`.

> Before verifying findings against DVWA, log in and set its security
> level to **Low** from DVWA's own Setup page — sqlmap/Loxs checks will
> correctly return `FALSE_POSITIVE` at "impossible"/"high" security
> levels, since the payloads genuinely don't work there. That's expected
> behavior, not a bug.

### Option B: Local / native setup

For development without Docker (Windows-oriented, since that's what the
bundled tool-setup script targets):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Clones sqlmap and fetches the Dalfox executable into tools/
python scripts/setup_tools.py
python scripts/setup_tools.py --check   # verify installation

uvicorn app.main:app --reload
```

SQLMap's REST API is started and stopped automatically alongside the
FastAPI app's own lifecycle — no separate process to manage. Dalfox runs
as a subprocess from `tools/dalfox/dalfox.exe` per XSS verification
request. You'll still need DVWA and/or Juice Shop reachable somewhere
(locally installed, or point `TARGET_SERVICE_MAP`/`TARGET_ALLOWLIST` at
wherever they're running) for verification to have a live target to
attack.

## Configuration

All configuration is environment-variable driven — see `.env.example` for
the full annotated list. The ones you're most likely to touch:

| Variable | Purpose |
|---|---|
| `TARGET_ALLOWLIST` | Comma-separated hosts ODIN is permitted to attack — the trust boundary described in [Scope & Safety](#scope--safety) |
| `AI_PROVIDER` | `ollama` (default, local-first — no evidence leaves the lab network) or `gemini` (requires `GEMINI_API_KEY`) |
| `SQLI_DEFAULT_MODE` / `SQLI_AUTO_ESCALATE` | SQLi verification intensity — `LITE` profile first, auto-escalating to `FULL` on an inconclusive/negative result |
| `LOXS_ENABLED` | Toggles the native Loxs verifier (LFI/Open Redirect/CRLF + corroboration) |
| `TARGET_SERVICE_MAP` | Maps a target base URL to its docker-compose service name, for automatic container recovery on verifier timeout/crash |
| `MAX_REQUESTS_PER_VERIFICATION` / `TIMEOUT_SECONDS` | Rate/time bounds enforced on every verification run |

## Using ODIN

1. Open the dashboard at `http://localhost:8000`.
2. **Upload Scan** — feed it a Burp XML export, a ZAP JSON report, or the
   included `sample_scanner_findings_advanced.json` to try it against the
   bundled DVWA/Juice Shop targets without needing your own scan first.
3. **Run Bulk Replay** — or verify findings individually from the
   Findings table.
4. Watch verification happen live under **Queue** / **Evidence Logs** —
   every tool call, payload, and response is streamed via SSE as it
   happens, with secrets automatically redacted.
5. Open **Reports** for the evidence-backed writeup per finding (payload,
   request/response, tool log, AI explanation, OWASP/CWE mapping), or
   **Scorecard** to compare false-positive rates across scanners and
   verifiers.

## API reference

Once running:

- **Dashboard:** `http://localhost:8000`
- **Interactive API docs (Swagger UI):** `http://localhost:8000/docs`
- **Health / build status:** `http://localhost:8000/api/health` — reports
  DB connectivity, each tool integration's live status, and a
  `build_marker` string useful for confirming a running container has
  actually picked up the latest code
- Route groups: `app/api/routes_findings.py`, `routes_verification.py`,
  `routes_results.py`, `routes_targets.py`, `routes_privacy.py`

## Project structure

```
app/
  adapters/         Thin per-tool adapter interfaces
  hubs/              Real tool execution: _sqlmap_impl.py, _dalfox_impl.py,
                      _wapiti_impl.py, _loxs_impl.py
  verification/
    verifiers/       One verifier per vulnerability class (sqli, xss,
                      csrf, lfi, open_redirect, crlf)
  classification/
    rules/           Deterministic YAML rule chains, one file per
                      vulnerability type
    rule_engine.py    First-match-wins evaluator
  orchestration/      Verification Orchestrator — scope, routing,
                      async execution
  ingestion/          Burp/ZAP/freeform parsers, normalizer
  ai/                 LLM explanation generation (Ollama/Gemini)
  evidence/           Secret scrubbing, OWASP/CWE mapping
  reporting/           Evidence-based report generation
  streaming/           Live SSE console (live_console_manager.py)
  models/              SQLAlchemy models + DB
  api/                 FastAPI route handlers
  static/              Frontend (HTML/CSS/vanilla JS dashboard)
scripts/               DB seed/reset, tool setup, precision/recall scoring
tests/                 Unit + real-tool end-to-end tests
tools/                 Vendored sqlmap fork, Dalfox binary
scratch/                Ad-hoc ground-truth validation scripts (see below)
PROJECT_OVERVIEW.md     Full architecture writeup
PROJECT_STATUS.md       Complete, dated changelog of every fix and why
```

## Testing & ground-truth validation

```bash
pytest                              # unit + integration tests
python scripts/precision_recall.py  # precision/recall against labeled data
```

Beyond the automated test suite, this project treats its own verdicts as
untrustworthy until independently checked — `tests/test_real_*_e2e.py`
exercise the actual SQLMap/Dalfox/Wapiti tools against real targets rather
than mocks, and `scratch/` contains standalone scripts (deliberately
written outside ODIN's own codebase — bypassing its REST API, rule
engine, and UI entirely) that manually probe DVWA with raw
boolean-differential and direct-CLI tests, used to catch cases where a
verdict looked wrong but the actual root cause was environment drift (a
DVWA container silently losing persisted state) rather than a pipeline
bug.

## Scope & safety

- Every verification request passes through a scope/policy gate before
  any tool executes — `TARGET_ALLOWLIST` is a hard boundary, not a
  suggestion; nothing outside it is ever attacked.
- `EXECUTION_MODE=CONTROLLED_LAB` and `MAX_REQUESTS_PER_VERIFICATION`
  bound how aggressively any single verification run can act.
- Live console output and stored evidence pass through a secret-scrubbing
  sanitizer before an LLM ever sees them, and before they're persisted —
  see `app/evidence/` for the redaction pass and its audit trail.
- ODIN is a research/lab tool. Do not point it at infrastructure you
  don't own or don't have explicit written authorization to test.

## Novelty highlights

- **Cross-verifier corroboration** — Loxs independently re-confirms
  high-value SQLi/XSS findings with a second technique before they're
  fully trusted.
- **Evidence-backed classification, always** — no verdict ships without a
  reproducible payload, request/response pair, and raw tool log.
- **AI as an explainer, never a decider** — the LLM analyzes locked
  evidence; it cannot change the rule-engine's verdict, and disagreement
  between the two is surfaced for human review, not silently resolved.
- **Automatic OWASP/CWE mapping** on every confirmed finding.
- **Automated XSS PoC evidence** — confirmed XSS payloads are replayed in
  a real headless browser and a screenshot of the actual execution is
  captured as proof.
- **Privacy-auditable AI** — sensitive fields are redacted before
  anything reaches the LLM, with a logged audit trail of exactly what it
  received.
- **Scanner quality scorecard** — ranks scanners (ZAP vs. Burp) per
  vulnerability class by measured false-positive rate, turning scanner
  trust into data instead of vendor reputation.
- **Built to survive a real, adversarial environment**, not just a clean
  demo dataset — see `PROJECT_STATUS.md` for the actual bugs this
  surfaced and fixed: SQLMap's stale per-hostname session cache producing
  false negatives, DVWA's anti-CSRF token silently rejecting every login
  test request, Dalfox exiting 0 while its internal event bus was
  actually failing, a real reflected-XSS bug in ODIN's *own* report UI,
  and DVWA silently losing all state on every container recreate.

## Known limitations / open items

Tracked transparently in `PROJECT_STATUS.md` rather than hidden:

- SQLMap's structured `/scan/{id}/data` result can occasionally come back
  empty despite the scan log clearly confirming a real injection — a
  log-narration fallback (with its own payload evidence) covers this, but
  the underlying API/data-shape mismatch in the vendored sqlmap fork is
  still being root-caused.
- Some SQLi findings show a discrepancy between ODIN's full LITE+FULL
  sqlmap sweep and manual ground-truth boolean-differential probing on
  certain blind-SQLi targets — under active investigation via the
  `scratch/` validation scripts.

## Documentation

- `PROJECT_OVERVIEW.md` — full architecture and design rationale
- `PROJECT_STATUS.md` — complete dated changelog: every bug found, root
  cause, and fix, across every round of hardening
- `SAMPLE_FINDINGS_ADVANCED_GUIDE.md` — walkthrough of the included
  sample findings dataset and what each one is designed to exercise

## Team

| Reg No | Name |
|---|---|
| 111623108008 | Darshini V |
| 111623108015 | Kalaiselvan G |
| 111623108017 | Kaven P.S |
| 111623108018 | Kaviya M |
| 111623108028 | Pinnamreddy Vivekananda Reddy |
| 111623108035 | Saiprasanna R |
| 111623108052 | Vishnu T.S |
| 111623108059 | Somisetty Nikhil |
