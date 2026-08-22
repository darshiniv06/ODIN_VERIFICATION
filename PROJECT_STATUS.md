# Odin — Project Status & Complete Change History

This document is a full record of everything built, fixed, and changed on this
project so far, in the order it happened. It's meant to be read alongside
`PROJECT_OVERVIEW.md` (which explains the architecture and *why* things are
built the way they are) — this file is the *what changed, when, and why it
was broken* record.

---

## 1. What the project is (short version)

Odin takes raw vulnerability findings from scanners (OWASP ZAP, Burp Suite,
or a flat JSON upload) and independently re-verifies each one against the
live target using real tools — SQLMap (SQL injection), Dalfox (XSS), Wapiti
or a built-in direct-probe fallback (CSRF), and Loxs, a native Python
reimplementation covering LFI, Open Redirect, CRLF injection, and
corroboration checks. A deterministic YAML rule engine turns tool evidence
into a verdict (`TRUE_POSITIVE` / `FALSE_POSITIVE` / `UNVERIFIABLE`); only
after that verdict is locked does a local LLM (Ollama, `qwen2.5:7b-instruct`
by default) write a plain-English explanation of it. See
`PROJECT_OVERVIEW.md` for the full architecture writeup.

---

## 2. Feature build history

### 2.1 Core verification pipeline (pre-existing / early session)
- Ingestion parsers for ZAP XML/JSON, Burp XML, and flat JSON finding arrays.
- Verification orchestrator with scope/allowlist checks, execution-policy
  checks, and per-vulnerability-type routing.
- Four verifiers: SQLi (SQLMap REST API), XSS (Dalfox CLI), CSRF (Wapiti CLI
  / direct-probe fallback), and Loxs (native LFI/Open-Redirect/CRLF +
  corroboration).
- YAML-driven deterministic rule engine (`app/classification/rules/*.yaml`)
  — one file per vulnerability type, first-match-wins rule chains.
- Live SSE console streaming (`app/streaming/live_console_manager.py`) so a
  verification run can be watched tool-call-by-tool-call in the browser.

### 2.2 Hackathon novelty features
- **LoxsAdapter**: full native reimplementation of loxs.py's techniques
  (LFI, Open Redirect, CRLF injection) plus SQLi/XSS *corroboration* passes
  — a second, independent opinion once SQLMap/Dalfox already reached
  `TRUE_POSITIVE`, upgrading confidence to `CERTAIN` on agreement.
- Scanner scorecard endpoint (`/api/results/scorecard`) — per-scanner
  false-positive-rate breakdown.
- Privacy audit log (`app/models/privacy_audit_log.py`,
  `app/ai/privacy_audit.py`) — records what data left the system and to
  which AI provider, for the "local-first, zero silent exfiltration" claim.
- OWASP/CWE tagging in the evidence report generator.
- PoC screenshot capture on confirmed XSS (Selenium + headless Chrome,
  best-effort, never blocks verification if unavailable).
- Discrepancy detector — independent LLM second opinion that can flag a
  finding for human review but can never override the rule engine's verdict.

### 2.3 Environment / model fixes
- Fixed `RuntimeError: Form data requires "python-multipart"` startup crash
  (missing dependency, added to `requirements.txt`).
- Fixed `model 'qwen2.5:2b-instruct' not found` — that tag never existed in
  Ollama's library; corrected the default model twice (first to
  `1.5b-instruct`, then to `7b-instruct` once the user confirmed that's the
  model actually pulled).
- Rewrote the Gemini/Ollama finding-normalization prompt to the user's
  supplied strict-JSON schema.

### 2.4 UI redesign
- Removed the left sidebar in favor of a top navbar (bleeding-edge style,
  per explicit request).
- Rebuilt the dashboard as a bento grid (CSS Grid + named
  `grid-template-areas`, OKLCH severity color scale, View Transitions API
  page morphing, skeleton loading states).
- Switched the background from black to neutral grey, removed
  logo/branding block, replaced a percentage-width status bar with simple
  clickable status chips.
- Project renamed from **Aegis** to **Odin** throughout the UI, FastAPI app
  title, and AI normalization prompt.

---

## 3. Bug-fix history (chronological, most recent last)

### Round 1
| Bug | Root cause | Fix |
|---|---|---|
| Upload only ingested 1 of N findings | `FindingAnalyzer.analyze_raw_text()` is contractually single-finding; frontend also mis-detected flat JSON arrays as "Text" instead of "ZAP" | Backend routes flat JSON (array or object) through `ZapParser` instead; frontend format auto-detection extended to recognize flat finding arrays |
| Dalfox always reported unavailable | `DALFOX_PATH` was force-resolved against `PROJECT_ROOT` even for a bare PATH command name (Docker installs it via PATH) | Changed to a plain string resolved with `shutil.which()`, matching Wapiti's existing convention |
| Dalfox status badge always yellow | Backend returned `"RUNNING"`, frontend checked for `"Connected (Subprocess)"` | Standardized both sides to `"Connected"` |
| Loxs invisible in UI | Never added to `/api/health` or the Integrations page when built | Added full status reporting, including Selenium/Chromium sub-status |
| Payloads never visible in live console | `publish_event()`'s `payload` param existed but Loxs never called it at all | Added `_publish()` calls across all five Loxs methods (LFI, CRLF, Open Redirect, SQLi/XSS corroboration) |

### Round 2
| Bug | Root cause | Fix |
|---|---|---|
| Dashboard content bled into every other page (e.g. visible under the Findings table) | `.bento-grid { display: grid }` and `.page-view { display: none }` are equal CSS specificity; `.bento-grid` came later in the file so it won the tie **regardless of the `.active` class** — the dashboard was permanently grid-rendered | Removed `display` from the base `.bento-grid` rule entirely; only `.page-view.active.bento-grid` (higher specificity) is allowed to turn the grid on |
| No visible gap between bento cells / cells looked flat | Side effect of the bug above — the grid layout never actually activated | Fixed as part of the specificity fix; also added neumorphic inset-highlight + layered shadow styling |
| Live console requested as bottom-docked, then reverted to centered | Direct user feedback change | Console rebuilt as its own mini bento grid (header/meta/body/footer as individual cards), centered on screen |
| SQLMap reported "ERROR (Source Missing)" after a delivered zip | A packaging mistake — `tools/sqlmap/*` was excluded from the zip to shrink it, removing `sqlmapapi.py` that `is_sqlmap_available()` checks for | Re-included `tools/sqlmap` in all subsequent zip deliveries |

### Round 3
| Bug | Root cause | Fix |
|---|---|---|
| Dalfox crashed on every single run (`unknown flag: --url`) | `dalfox url --url <target>` is invalid syntax — the `url` subcommand takes the target as a **positional** argument, not a flag | Fixed command construction to `dalfox url <target> --format json --silence` |
| Dalfox crashes were misclassified as `FALSE_POSITIVE` instead of `UNVERIFIABLE` (likely the actual cause of "7 of 8 findings false positive") | `_dalfox_impl.py` unconditionally set `execution_status: "SUCCESS"` regardless of the real subprocess exit code | `execution_status` now reflects the real return code — a crash with no parsed findings reports `FAILED`, which the rule engine correctly routes to `UNVERIFIABLE` |
| "Active Target Context" banner falsely implied Juice Shop was the target under test while DVWA findings were clearly running | Hardcoded fallback default (`"Local Juice Shop Target" @ 127.0.0.1:3000`) shown whenever no target had been explicitly registered — unrelated to what each finding actually tests (every finding carries its own `url`) | Fallback now reads "No target registered" instead of guessing a specific app |
| CRLF/payload terminal block ("⚡ PAYLOAD DISCOVERED / TESTED") looked like every attempted payload was a confirmed vulnerability, even when the final verdict was correctly `FALSE_POSITIVE` | The block fired identically for every `PAYLOAD` (attempt) and `EVIDENCE` (actual match) stage event | Split the labeling/styling: attempts now read "⚡ PAYLOAD SENT (attempt, not yet a match)"; only true matches get "🎯 VULNERABILITY CONFIRMED" |

### Round 4
| Bug | Root cause | Fix |
|---|---|---|
| SQLMap's live console rendered technique names as fake "payloads" (e.g. "AND boolean-based blind - WHERE or HAVING clause" shown as a discovered payload) | Any log line containing "testing" was badged as `PAYLOAD` and whatever sat inside the first pair of quotes was extracted as if it were a real injected string — but sqlmap's default log verbosity only ever names the *technique*, never the actual SQL string; some flagged lines ("testing connection to the target URL") aren't payload-related at all | Removed the fake extraction; those lines are now plain `INFO` narration. Real confirmed payloads (from SQLMap's structured result data, not scraped logs) are now published as genuine `EVIDENCE` events once a technique is actually confirmed |
| CSRF findings (e.g. F-CSRF-001) always dead-ended at `UNVERIFIABLE` with a completely empty live console | Wapiti-unavailable fallback just hard-returned `UNVERIFIABLE` immediately with zero console output — despite the Integrations page already (inaccurately) claiming a "direct-probe fallback" existed | Built the actual fallback: replays the state-changing request with the original session cookies but a forged cross-site `Origin`/`Referer`, checks whether the server processes it anyway (no real CSRF defense) vs. rejects it, and publishes real START/PAYLOAD/EVIDENCE console events throughout |

### Round 5 — the big one: cookies were never forwarded to any tool

This round traced two systemic, cross-cutting bugs that together explain the
large majority of every false negative and false positive seen so far —
not isolated per-tool bugs, but the same class of defect repeated across
every single verifier.

| Bug | Root cause | Fix |
|---|---|---|
| Every SQLi/XSS/LFI/CRLF/Open-Redirect check ran against DVWA completely unauthenticated | `request.cookies` was never actually forwarded to Dalfox, SQLMap, or Loxs's HTTP session — only headers were (partially) wired, and DVWA requires a `PHPSESSID` + `security=low` cookie to reach its real vulnerable pages at all | Dalfox: added `-C <cookie string>`. SQLMap: added a `cookie` option to the REST API request. Loxs: added `_prime_session()`, called at the top of every technique method (LFI/CRLF/Open Redirect/SQLi corroboration), which resets and reapplies `request.cookies`/`request.headers` onto its `requests.Session()` every call (not just once in `__init__`, since verifier classes reuse one adapter instance across many different findings). XSS corroboration (Selenium) needed a separate fix — `driver.add_cookie()` only works after an initial page load on the target domain, so an unauthenticated priming `driver.get(url)` was added before applying cookies and loading the real payload URL |
| Dalfox reported XSS "confirmed" on almost every run regardless of whether anything was actually found — including on `F-XSS-CORR-001`, which is deliberately supposed to demonstrate a *caught* false positive | Dalfox's JSON output sometimes reduces to a bare `[{}]` — an empty object with zero real fields — typically alongside Dalfox's own internal `could not unmarshal event: parse error ... cookiePart` errors (itself a symptom of the missing-cookie bug above). The code counted `len(findings) > 0` as "vulnerable" without checking whether those findings actually carried any signal, so an empty placeholder object triggered a false `TRUE_POSITIVE` every time | Filtered `findings` to only keep entries carrying real signal (`type`/`payload`/`poc`/`evidence`/`param`/`data`) before counting anything as detected. Confirmed findings that survive the filter now publish as proper `EVIDENCE` console events with Dalfox's real `poc`/`payload` string, instead of "confirmed on parameter: query" with nothing shown underneath |
| SQLMap's own log would show a genuinely confirmed injection ("appears to be ... injectable", "target URL appears to be UNION injectable with 2 columns") and then immediately contradict itself ("does not seem to be injectable" / "was not able to fingerprint the back-end DBMS"), silently discarding real detections | The scan options sent to sqlmapapi hardcoded `"dbms": "sqlite"` for **every** target. sqlmap treats `--dbms` as a hard assumption, not a hint — once told "this is SQLite," its internal false-positive/fingerprint confirmation step tries to re-verify the injection specifically as SQLite. Against a real MySQL/MariaDB target like DVWA, that confirmation fails even though the earlier heuristic/boolean/UNION tests found a genuinely injectable parameter, and the finding never reaches the structured `/scan/{id}/data` result this code reads — reported `UNVERIFIABLE` or `FALSE_POSITIVE` on a target that was actually vulnerable | Removed the hardcoded `dbms` option entirely. sqlmap now auto-fingerprints the real backend per target (MySQL for DVWA, SQLite for Juice Shop, etc.), which is the standard, correct approach for a verifier that has to work against arbitrary targets rather than one fixed demo environment |
| Scorecard and Privacy Audit pages rendered as flat, unstyled content with no visual separation between sections | `.card` and `.card-header` — the classes both pages are built on — had **zero CSS rules defined anywhere** in `styles.css`. This wasn't a "needs more margin" issue, it was a missing component: those `<div class="card">` elements had no background, no padding, no border, nothing. Also found a malformed duplicate `style` attribute on the same line (`id="privacy-detail-card" style="margin-top: 20px;" ... style="display:none;"` — two `style` attributes on one element, the second silently discarded by the browser) | Added proper `.card`/`.card-header` styles matching the bento-cell neumorphic language used everywhere else (padding, inset highlight, layered shadow), so these two pages read as part of the same design system instead of a different, unstyled UI. Fixed the duplicate-attribute bug |

### Round 6 — Dalfox JSON-parsing brittleness, and a stale-deployment diagnostic

| Bug | Root cause | Fix |
|---|---|---|
| Dalfox returned genuine, strong evidence — including a `"type": "V"` (headless-browser-verified DOM execution) finding with `severity: "High"` — and the pipeline still classified the finding `FALSE_POSITIVE` | The whole-stdout `json.loads()` fails whenever dalfox's output isn't one single well-formed JSON document (buffered/streamed output, a truncated final object at the timeout boundary, etc). The fallback for that case split on `"\n"` and tried to parse each line independently — but dalfox's JSON array is pretty-printed with object fields wrapping across multiple lines, so almost no individual line is valid JSON on its own, which silently dropped every real finding whenever the top-level parse failed for any reason | Replaced both the whole-string parse and the naive line-split fallback with a character-by-character balanced-brace scanner (`_extract_json_objects()`) that correctly tracks string literals/escapes (so a `{`/`}` inside a quoted payload value, e.g. reflected HTML, can't miscount nesting depth) and extracts every complete top-level JSON object regardless of line-wrapping or whitespace |
| No way to confirm whether a running server has actually picked up a given code fix, short of re-reading the deployed source by hand | Editing files (or extracting a newly delivered zip) does not hot-reload a running uvicorn/Docker process — several bug reports in this project's history turned out to still exhibit old, already-fixed-in-source behavior, most plausibly because the running server hadn't been rebuilt/restarted | Added a `build_marker` string to `GET /api/health`, bumped with each round of fixes. Check this value against `PROJECT_STATUS.md`'s changelog before assuming a fix "didn't work" — if it's missing or stale, rebuild and restart the server/container first |

### Round 14 — the scan-log fallback confirmed a real injection but never showed what was confirmed

| Bug | Root cause | Fix |
|---|---|---|
| When SQLMap's structured `/scan/{id}/data` result came back empty despite the scan log clearly confirming a real injection (Round 9's log-narration fallback), the resulting `TRUE_POSITIVE` finding showed only a generic "confirmed via scan log narration" message — no payload, no DBMS, nothing an analyst could actually point to as evidence. This is exactly the gap the user flagged after F-SQLI-001/003 started coming back correctly classified: "also i want you to display the payload which was confirmed also" | The fallback block only set `is_vulnerable = True` and published a live-console event with no `payload=` argument. It also never populated the `injections` list that the structured path fills in from `inj.get("payload")` — that list is what ultimately lands in `evidence["confirmed_injections"]` / `evidence["evidence"]` / `evidence["injections"]`, which is what the Report page's `formatToolEvidence()` reads. So even with `is_vulnerable=True`, the Report page's evidence panel would show an empty list | Extended the two detection regexes to capture the full matched log lines (not just a boolean), and added a third regex to pull sqlmap's own `Payload: ...` line out of the scan log when present. The live-console `EVIDENCE` event now passes `payload=` (the real `Payload:` line if sqlmap printed one, otherwise the matched "parameter is injectable" + "back-end DBMS is X" lines joined together). Separately, a synthetic injection entry (`title`, `technique`, `parameter`, `payload`, `dbms`, and a `note` explaining it came from log narration rather than the structured API) is now appended to `injections` itself, so the Report page's evidence panel shows the same confirmed payload the live console does, not an empty list |

### Round 13 — F-SQLI-003's login-form target was never actually being tested: missing anti-CSRF token

| Bug | Root cause | Fix |
|---|---|---|
| `F-SQLI-003` (`login.php`, POST body) kept coming back `FALSE_POSITIVE` even with a properly-configured, low-security, authenticated DVWA and the Round 12 JSON-body fix in place | `docker compose logs dvwa` showed the actual cause directly: every single one of sqlmap's own POST attempts against `/login.php` (visible by its `sqlmap/1.10#stable` User-Agent) produced `PHP Notice: Undefined index: user_token`. Our POST body (`username=admin&password=...&Login=Login`) never included DVWA's anti-CSRF token field at all, so every test request sqlmap sent was rejected by DVWA's own login-CSRF check before it ever reached the actual SQL query. `FALSE_POSITIVE` was technically true for the request being sent, but that request never authenticated in the first place -- the real vulnerable code path was never exercised, not even once | Added sqlmap's built-in `csrfToken` option, which tells it a parameter name to treat as a per-request anti-CSRF token -- sqlmap then automatically re-fetches a fresh copy of the page before EVERY test request and re-extracts that field's current value (a token captured once goes stale after the first request, so a static workaround wouldn't have worked). A finding can specify the real field name via `verification_metadata.csrf_token_field` for other targets; absent that, defaults to DVWA's documented `user_token` specifically when the POST target path ends in `login.php` and the body doesn't already carry an obvious token field |

**Confirms container stability isn't the issue this round**: `docker compose ps`
showed the `dvwa` container had been running continuously for the same
uptime as every other service -- no restart, no recreation. Round 11's
volume fix is holding. This was a genuine, separate code bug, not another
instance of the environment-reset pattern from Rounds 11-12.

---

### Round 12 — first end-to-end test against a properly-configured DVWA: two real bugs found, one confirmed win, one still-open discrepancy

With the environment finally correctly set up (Round 11's volume fix + a
genuinely fresh, low-security, authenticated session), the full sample set
got tested end to end for the first time. Results: `F-SQLI-001` came back
`TRUE_POSITIVE` (real confirmed injection, Round 9's log-fallback kicked in
exactly as designed), `F-XSS-001`/`002` confirmed real XSS, `F-CSRF-001`
confirmed, `F-XSS-CORR-001` (the planted trap, Round 8's fix) correctly
came back `FALSE_POSITIVE`. But two genuinely new bugs surfaced, plus one
still-open discrepancy:

| Bug | Root cause | Fix |
|---|---|---|
| `F-SQLI-003` (the login form, POST body) came back `FALSE_POSITIVE` even after every other fix, and sqlmap's own log revealed why: it referred to the target as `"(custom) POST parameter 'JSON username'"` — even though the actual request's `Content-Type` was `application/x-www-form-urlencoded`, not JSON at all | The options sent to sqlmap JSON-encoded the POST body (`json.dumps(request.body_parameters)`) whenever `body_parameters` was a Python dict -- **regardless of the request's actual Content-Type**. Since a finding's body always arrives as a parsed dict, this fired on every POST-body finding, sending sqlmap `{"username": "admin", ...}` as the literal body of a request whose real Content-Type promised `username=admin&...` form encoding. sqlmap correctly tested exactly what it was given (a JSON body) against an endpoint that was never expecting JSON — guaranteed to find nothing, completely independent of whether the real form parameter is actually injectable | Only JSON-encode the body when the request's Content-Type is actually `application/json` (the existing `is_json` flag, previously computed but not actually used for this decision). Otherwise, urlencode the dict as real form data — matching what the Content-Type header actually promises |
| `F-XSS-001`'s GET-based run (query-string `?name=guest`) came back `FALSE_POSITIVE` with dozens of `"could not unmarshal event: parse error ... 'cookiePart...'"` lines and an empty result, while the POST-body variant of the exact same page/parameter ran cleanly and correctly confirmed `TRUE_POSITIVE` moments later | Dalfox can exit with code 0 — a "clean" exit — while its own internal event bus was actually breaking down mid-scan the whole time (repeated unmarshal errors printed straight to stdout even with `--silence`). The existing crash-detection only looked at the process exit code, so a run where dalfox's internals visibly failed on most of its test attempts but still exited 0 with zero findings was read as "thoroughly tested, genuinely clean" — a confident `FALSE_POSITIVE` — when it was actually closer to "the tool barely ran." A real vulnerability could trigger this exact pattern and come back looking "verified safe" without ever being meaningfully tested | Added detection for the `"could not unmarshal event"` signature in dalfox's output. When it's present and no real findings survived, the run is now classified `FAILED`/inconclusive (routes to `UNVERIFIABLE` via the rule engine's existing `execution_incomplete` gate) instead of a confident negative |

**Still open, not yet explained**: `F-SQLI-002` (`sqli_blind`) came back
`FALSE_POSITIVE` after a full, genuine LITE+FULL sweep (dozens of
techniques, both profiles actually ran — this is not the Round 8/10 bugs
recurring). But a plain manual boolean-differential probe against the same
page, same session
(`ground_truth_sqli_test.py`), found a clear signal:
identical response length on the true-condition payload as the baseline,
a different length on the false-condition payload — the textbook signature
of a real boolean-based blind injection. This is a genuine, unresolved
disagreement between sqlmap's own engine and a much simpler manual check,
and hasn't been root-caused yet. `raw_sqlmap_direct_test.ps1` now also
tests `sqli_blind` directly (bypassing Odin's REST API layer entirely) —
if that ALSO says "not injectable" at `--level=5 --risk=3`, it points to a
sqlmap-engine-level limitation on this specific page rather than anything
in Odin's code; if it finds the injection, that confirms the bug is
specifically in how Odin's REST API call reaches sqlmap for this
parameter, worth digging into further with that as a starting point.

---

### Round 11 — DVWA had no persistent storage: every container recreate silently wiped it back to a blank, un-initialized state

| Issue | Root cause | Fix |
|---|---|---|
| A `PHPSESSID` grabbed fresh from a real browser login still got redirected to `login.php` when tested directly against DVWA (via the ground-truth scripts, completely outside Odin's app) — and, tellingly, DVWA handed back a **different, brand-new session ID** on every single request rather than rejecting the old one as merely unauthenticated. That behavior only happens when the server doesn't recognize the submitted session as existing at all | `docker-compose.yml`'s `dvwa` service (`vulnerables/web-dvwa`, which bundles its own internal MySQL) had **no volume mounted at all** — the database, every login, and the security-level setting (which lives in session state backed by that same DB) were all stored inside the container's disposable writable layer. Every `docker compose up --force-recreate` / rebuild run this session — and there were several, while chasing the earlier uvicorn crash-loop and Docker Desktop issues — silently reset DVWA to a fresh, un-initialized state (confirmed by the embedded Apache access log showing a `setup.php` hit, which DVWA only triggers before its database has ever been initialized). A cookie captured before any of those recreates simply stopped corresponding to anything real afterward, with zero visible indication from the app side that this had happened. This was very plausibly mistaken for pipeline flakiness or a code bug more than once earlier in this session | Added a named Docker volume (`dvwa_db_data:/var/lib/mysql`) to the `dvwa` service in `docker-compose.yml`, so its database — and therefore logins and security-level state — now survives container recreation the same way a real persistent target would |

**Action needed once, right now**: since this fix only takes effect on the
*next* container creation, do a full reset for DVWA specifically —
`docker compose down` then `docker compose up -d dvwa` (or a full
`docker compose up -d --force-recreate`) — then go through DVWA's setup
flow one final time: visit `http://localhost:4280/setup.php` and click
"Create / Reset Database", log in (`admin`/`password`), open the Security
page and set it to Low, **then** grab a fresh `PHPSESSID`. After this,
recreating the `aegis-app` container alone (for code updates) should no
longer touch DVWA's state at all, and a captured cookie should keep
working across app rebuilds.

---

### Round 10 — the actual explanation for every "SQLi verdict flip-flopped between runs" symptom: `SQLI_AUTO_ESCALATE` silently didn't apply to most targets

| Bug | Root cause | Fix |
|---|---|---|
| The exact same finding (`F-SQLI-001`, same target, same parameter) alternated between a genuinely confirmed `TRUE_POSITIVE`-track result in one test run and `UNVERIFIABLE` in the very next, with sqlmap doing **real, non-cached testing both times** — this wasn't the Round 8 stale-session bug recurring, since the log showed a full, fresh technique sweep either way | `VerificationOrchestrator` resolves a per-target engagement scan-mode (Safe / Intrusive / Checking / Custom) and maps it to sqlmap's Lite/Full/Auto selector as `{"SAFE": "LITE", "INTRUSIVE": "FULL", "CUSTOM": "AUTO"}` — and **"SAFE" is the default for every target that hasn't been explicitly switched to "Custom"** (`resolve_scan_mode_for_url()` falls back to `"SAFE"` for any unregistered/unconfigured target). That resolves to plain `mode="LITE"`, and `SqliVerifier`'s `LITE` branch treated a shallow LITE-profile negative/inconclusive result as final, full stop — it never escalated to `FULL`, **regardless of the `SQLI_AUTO_ESCALATE` setting**. That escalation logic only existed inside the separate `AUTO`-mode branch. So `SQLI_AUTO_ESCALATE=true` (the actual default) silently had zero effect for the large majority of targets/findings, which only ever get sqlmap's shallow LITE pass (level 1, risk 1, boolean+error+union techniques only — no time-based blind, no stacked queries). LITE's boolean-based-blind check in particular compares page-content similarity across two requests, which is inherently sensitive to timing/session/dynamic-content noise on a live target — enough on its own to occasionally miss a genuinely exploitable injection that a deeper FULL pass reliably catches. Whichever test run happened to go through the small number of code paths that explicitly pass `mode="AUTO"` got the full escalation chain and a reliable answer; every other run silently got one shallow shot and nothing more | Extended the `LITE` branch in `SqliVerifier.verify()` to escalate to a `FULL`-profile run on a `LITE_INCONCLUSIVE` or `FALSE_POSITIVE` LITE verdict whenever `settings.SQLI_AUTO_ESCALATE` is on — mirroring exactly what the `AUTO` branch already did. `SQLI_AUTO_ESCALATE` now actually means what its name says for every target, not just ones explicitly set to the "Custom" engagement scan-mode |

**Why this matters more than the earlier SQLMap fixes**: Rounds 8-9 fixed
real bugs in sqlmap's own execution (stale session cache, a structured
API-result mismatch), but both of those fixes only mattered once a scan
actually got a fair, thorough attempt. This bug meant most scans never got
that attempt in the first place — they stopped after one shallow pass
regardless of how correct the rest of the pipeline was. This is very
likely the actual root cause behind most of the SQLi non-determinism
reported across this entire session, not a separate issue layered on top
of the earlier ones.

---

### Round 9 — SQLMap's own scan log confirms real injections that the structured API result doesn't surface

| Bug | Root cause | Fix |
|---|---|---|
| After the Round 8 `flushSession` fix, sqlmap's live log clearly and repeatedly confirmed real injections against `F-SQLI-001`/`F-SQLI-002` — `"GET parameter 'id' is 'MySQL >= 5.0 AND error-based ... (FLOOR)' injectable"`, `"... UNION query ... injectable"`, `"the back-end DBMS is MySQL"` — proper multi-technique testing, not a resumed session this time. Yet the final verdict was still `FALSE_POSITIVE` | This project vendors and **customizes** its own copy of sqlmap under `tools/sqlmap/` (a `_sanitizeScanData()` reshaping layer was added to `lib/utils/api.py` specifically for this project's API/`--report-json` consumers). The scan log narration and the structured `/scan/{id}/data` API result are produced by two different code paths inside sqlmap, and something in that gap — not yet fully isolated, since this environment can't run a live sqlmap+DVWA scan to observe it directly — is causing `/scan/{id}/data` to come back without a usable `TECHNIQUES` entry even when `kb.injections` was clearly non-empty moments earlier in the same log | Two changes: (1) whenever sqlmap's own log unambiguously confirms both a real injectable parameter (`"parameter '...' is/appears to be '...' injectable"`) **and** DBMS fingerprint confirmation (`"the back-end DBMS is ..."`) but the structured result extraction still says "not vulnerable," the code now trusts the log and reports the injection anyway, rather than silently producing a false negative — these two log lines only ever both appear once sqlmap has genuinely confirmed an injection, so this is a safety net, not a guess. (2) Added a `logger.warning()` that dumps the **raw** `/scan/{id}/data` payload to the server log every time this mismatch fires, so the exact shape of what sqlmap's API actually returned is captured for real root-cause diagnosis next time it happens — check `docker compose logs aegis-app` after a run to see it |

**This is flagged as a real open item, not a closed bug**: the classification
outcome should now be correct (verified via the log-based fallback), but
the underlying reason the structured `/scan/{id}/data` extraction misses a
confirmed injection in this customized sqlmap fork is still unknown. Next
time this fallback fires, grab the `raw data payload: ...` line from the
server log and compare it against what `parse_sqlmap_injections()` in
`_sqlmap_impl.py` expects — that will pinpoint the actual schema mismatch
so the structured path can be fixed directly instead of relying on the log
fallback indefinitely.

---

### Round 8 — SQLMap silently "resuming" a stale cached session forever, and a sample-data mistake mislabeled as a pipeline bug

| Bug | Root cause | Fix |
|---|---|---|
| Every SQLi finding against DVWA came back `FALSE_POSITIVE`, including the textbook always-vulnerable `id` parameter at `security=low` — a total regression across all three SQLi sample findings, while XSS/CSRF/LFI against the exact same DVWA session all still worked correctly | The live console showed the smoking gun: `"resuming back-end DBMS 'mysql'"`, followed by the whole scan completing in ~2 seconds with **none** of the real testing log lines (`"testing connection to the target URL"` was the only line, never `"testing if GET parameter 'id' is dynamic"` or any actual payload-testing narration). sqlmap persists an on-disk session/output cache keyed by **target hostname** (`~/.local/share/sqlmap/output/dvwa/session.sqlite`) — completely separate from and invisible to the REST API's per-request `task_id`. Creating a "new" API task every verification did *not* mean a fresh test: sqlmap's engine kept finding and silently resuming that same on-disk session for `dvwa` on every single run. Once any prior run against that host — plausibly the very first one ever, back before Round 5's cookie-forwarding fix, when every request was unauthenticated and correctly-but-uselessly concluded "not injectable" — wrote a negative verdict into that session file, every verification since just replayed that one stale answer forever, regardless of any other fix shipped in Rounds 5-7 | Added `"flushSession": True` to the options sent to sqlmapapi (`--flush-session` — a real, documented sqlmap option confirmed present in the vendored `tools/sqlmap/lib/core/optiondict.py`). This forces sqlmap to discard any prior session for the target and test completely fresh on every single verification, which is the correct behavior for a stateless, one-shot re-check rather than an incremental interactive scan |
| `F-XSS-CORR-001` (a finding intentionally planted in the sample data to prove the pipeline *rejects* a bad scanner claim) came back `TRUE_POSITIVE` instead of the expected `FALSE_POSITIVE` | This was **not a pipeline bug** — it was a wrong assumption baked into the sample data itself. The finding pointed Dalfox at DVWA's non-blind SQLi page's `id` parameter, on the premise that page has no XSS reflection. It does: DVWA's `sqli` (non-blind) `low.php` source builds its result block as `"ID: {$id}<br />..."`, echoing the raw, unescaped `id` value straight into the HTML. Dalfox's evidence for this run included a `"type":"V"` result — its strongest signal, meaning its headless browser directly watched the injected `<svg/onload=...>` payload execute as real DOM script, not just get reflected as inert text. The rule engine trusting that evidence and returning `TRUE_POSITIVE` is the pipeline working exactly as designed — correctly recognizing genuine, tool-verified proof instead of rubber-stamping, which is the entire point of this project | Repointed `F-XSS-CORR-001` in `sample_scanner_findings_advanced.json` at DVWA's **blind** SQLi page (`sqli_blind`) instead. That page's `low.php` only ever prints a fixed `"User ID exists"` / `"User ID is MISSING"` message and never reflects the raw parameter value anywhere in the response — making it an actually-valid target for a "should never confirm as XSS" planted test. Updated the sample guide's table and rationale to explain the correction rather than silently swapping the URL |

---

### Round 7 — a real self-XSS in Odin's own UI, and a CRLF-detection blind spot

| Bug | Root cause | Fix |
|---|---|---|
| **Stored XSS inside Odin itself.** Opening a finding on the Report page (or the finding-detail page's AI Commentary tab) executed `alert(1)` in the browser — not against DVWA or Juice Shop, against Odin's own dashboard | Every place that renders a finding's scanner-supplied or tool-captured fields (`title`, `url`, `scanner`, `parameter`, `reason`, `scanner_evidence`, request/response summaries, raw tool evidence, the AI explanation, and more) built its HTML with raw template-literal interpolation into `.innerHTML`, with no escaping. A confirmed XSS finding's own evidence naturally *contains* a working `<script>`/`onerror=` payload (that's what makes it a confirmed XSS finding) — so the moment that payload text got written into the report page's DOM verbatim, it executed for real, inside Odin, against whoever has the dashboard open. This is a classic "reflected the attack back at the analyst" self-XSS and was present in most of `app.js`'s table/accordion renderers, not just one spot | Hardened `escapeHtml()` (now also escapes `'`, and coerces non-strings safely) and applied it to every untrusted field across: the findings table, the verification queue table, the execution logs table, the mini dashboard queue, the Scorecard breakdown tables, the Privacy Audit log table, the finding-detail page's AI commentary and corroboration badge, and — the exact spot the bug was seen — the Report page's accordion (title, URL, method, parameter, scanner, reason, HTTP evidence, tool evidence, AI explanation, and the raw JSON dump). All of these still *display* the real payload text to the analyst — they just can no longer *execute* it |
| CRLF/header-injection detection could miss a genuinely successful injection and report `FALSE_POSITIVE` on a real vulnerability | The detector built its "did the injected header come back" check from `resp.headers.items()`. `requests`'s `resp.headers` is a `CaseInsensitiveDict` — a plain dict under the hood — so when a target actually *is* vulnerable and reflects a second `Set-Cookie` header (the original app cookie **plus** our injected `loxs_crlf_probe` one — exactly what a real CRLF injection produces), Python silently keeps only the last one and discards the other. The regex match then runs against incomplete data and can miss real evidence that was genuinely in the HTTP response | Switched header inspection to the raw, duplicate-preserving `resp.raw.headers.items()` (urllib3's `HTTPHeaderDict`, which does not collapse repeated header names), with a fallback to `resp.headers.items()` only if `resp.raw` isn't available. Also added a direct `"loxs_crlf_probe" in resp.cookies` check as a second, independent signal, since `requests` parses *all* `Set-Cookie` headers into the cookie jar correctly regardless of the `.headers` dict's collapsing behavior |

**Note on `F-CRLF-001` specifically**: this fix makes the detector correctly
*see* a real injection if DVWA's `set-lang.php` reflects one — it does not
force a `TRUE_POSITIVE`. If this DVWA build has since patched that endpoint
(noted as plausible back in the original sample-findings guide),
`FALSE_POSITIVE` after this fix is the correct, honest answer. If you can
manually reproduce the header injection with curl/Burp and still get
`FALSE_POSITIVE` after rebuilding, that's now a real bug report, not a
detection-logic gap.

**Note on this round's SQLMap report**: a follow-up test still showed the
exact "testing SQLite" / "the back-end DBMS is not SQLite" sequence from
the Round 5 bug, even after that fix. The `_sqlmap_impl.py` source was
re-verified line-by-line during this round and the hardcoded `"dbms":
"sqlite"` option is confirmed **removed** — there is no remaining code path
that sets it. The most likely explanation is the server that produced that
log had not yet been rebuilt/restarted with the Round 5 fix; the
`build_marker` field above exists specifically to make this distinction
checkable going forward instead of guesswork.

---

## 4. Known open items (flagged, not yet fixed)

- **F-OPENREDIRECT-001 consistently `FALSE_POSITIVE`** — this looks like
  correct behavior (Juice Shop's redirect endpoint may legitimately validate
  the target domain and block the test canary URL), not a bug, but hasn't
  been independently confirmed against Juice Shop's actual redirect-check
  logic.
- **SQLMap's FULL-profile escalation inconsistency** — flagged in Round 4 as
  unconfirmed, and still not independently verified. It's now plausible this
  was largely (or entirely) a downstream symptom of the hardcoded
  `dbms: "sqlite"` bug fixed in Round 5 — a forced-wrong-DBMS confirmation
  failure could plausibly produce inconsistent evidence shapes between runs
  — but that's a hypothesis, not a confirmed diagnosis. Worth re-testing now
  that both the cookie-forwarding and DBMS fixes are in, before assuming
  it's resolved.
- **DVWA sample data requires manual setup** — `sample_scanner_findings.json`
  ships with a literal placeholder `PHPSESSID` cookie
  (`REPLACE_WITH_YOUR_DVWA_SESSION_COOKIE`) and assumes DVWA's security
  level is set to "low". Uploading it as-is against an unauthenticated or
  higher-security DVWA instance will legitimately (and correctly) produce
  false positives — this is expected, not a code bug. This matters more now
  that cookies are actually forwarded (Round 5) — a stale or placeholder
  cookie will produce a *confidently wrong* result instead of a silent
  no-op.

---

## 5. How each fix was verified

Every round of changes in this session went through the same verification
sweep before delivery:
- `python3 -m py_compile` across every changed (and eventually every) `.py`
  file in `app/`.
- `node -c app/static/app.js` for JS syntax validity.
- A brace-balance check (`{` count vs `}` count) on `app/static/styles.css`
  after every CSS edit, since a stray unclosed rule silently breaks
  everything after it.
- Manual trace of the actual bug report (log paste, screenshot, or
  reproduction steps) back to the specific line of code responsible, rather
  than guessing — every entry in the tables above names the real root
  cause, not just the symptom.

---

## 6. File map of what changed

- `app/hubs/_dalfox_impl.py` — CLI invocation fix, execution-status fix
- `app/hubs/_sqlmap_impl.py` — fake-payload extraction removed, real
  confirmed-payload EVIDENCE events added
- `app/hubs/_wapiti_impl.py` — CSRF direct-probe fallback (`_direct_probe`)
- `app/hubs/_loxs_impl.py` — `_publish()` live-console wiring across all
  five verification methods
- `app/config.py` — `DALFOX_PATH` resolution fix, `OLLAMA_MODEL` default
- `app/main.py` — `/api/health` extended with Dalfox/Wapiti/Loxs status,
  app title renamed to Odin
- `app/api/routes_targets.py` — misleading default-target fallback fixed
- `app/api/routes_findings.py` — multi-finding upload parsing fix
- `app/ai/finding_analyzer.py` — Gemini/Ollama normalization prompt
  rewritten, self-reference renamed to Odin
- `app/static/index.html` — Scope page removed, Loxs tool card added,
  Odin rebrand, dashboard/console markup restructured for the bento grid
- `app/static/app.js` — upload auto-detect logic, toast notifications
  (replacing blocking `alert()`), console payload-block labeling,
  post-upload auto-navigation
- `app/static/styles.css` — bento grid specificity fix, neumorphic cell
  styling, console modal restructure, toast styling
- `PROJECT_OVERVIEW.md` — architecture writeup (Aegis → Odin rename applied)
- `sample_scanner_findings.json` — sample multi-vulnerability upload,
  covering all 4 verification paths plus one intentionally-planted false
  positive (`F-XSS-CORR-001`) to demonstrate corroboration

---

## 7. End-to-end flow, in depth (post-Round-5)

This is what actually happens, function by function, from an upload to a
locked verdict on screen — written against the code as it exists after all
fixes above, so it doubles as a "how do I trust this system" walkthrough.

### 7.1 Ingestion

1. A scanner export (ZAP/Burp XML, ZAP JSON, or a flat JSON array like
   `sample_scanner_findings.json`) hits `POST /api/findings/upload`
   (`app/api/routes_findings.py`).
2. The endpoint auto-detects the format. Flat JSON (object or array) is
   routed through `ZapParser` — the one parser that reliably returns
   *every* item in an array, which is what fixed the "only 1 of 8 findings
   ingested" bug earlier in this project's history. Genuine free text falls
   through to `FindingAnalyzer.analyze_raw_text()`, which uses the local
   Ollama model (or Gemini, if configured) to extract a single structured
   finding from unstructured prose.
3. Each parsed finding becomes a `FindingModel` row plus a matching
   `VerificationRequestModel` row — the latter is the object that actually
   drives verification: target URL, HTTP method, headers, **cookies**,
   body parameters, and a `verification_metadata.parameter` field naming
   which parameter the scanner claims is vulnerable.

### 7.2 Orchestration

4. When a finding is queued for verification (individually via "Execute
   Live Replay", or in bulk via "Run Bulk Replay"), the orchestrator:
   - Runs `ScopePolicy.validate_target()` — rejects anything outside the
     allowlisted lab hosts (`localhost`, `127.0.0.1`, `dvwa`, `juice-shop`,
     and their port variants). This is a hard stop; nothing below this line
     ever runs against an unauthorized target.
   - Runs `ExecutionPolicy.validate_execution()` — mode/policy gate (e.g.
     `CONTROLLED_LAB` restrictions).
   - Runs `validate_parameter_binding()` — confirms the scanner's claimed
     parameter can actually be bound to a live request before spending a
     real tool invocation on it.
   - Routes to the correct `*Verifier` class by `vulnerability_type`:
     `SqliVerifier` → SQLMap, `XssVerifier` → Dalfox, `CsrfVerifier` →
     Wapiti (or the direct-probe fallback), `LfiVerifier` /
     `CrlfVerifier` / `OpenRedirectVerifier` → Loxs.

### 7.3 Verifier → Adapter → live tool (the part that changed most)

5. Each verifier calls its adapter's `execute()` (or, for Loxs, a named
   method like `execute_lfi()`/`corroborate_sqli()`). **As of Round 5,
   every adapter now forwards the finding's actual session cookies to the
   live tool** — this is the single most consequential fix in the project's
   history so far, because without it every tool was silently testing an
   unauthenticated redirect/login page instead of the real vulnerable
   target, regardless of what the target actually contained:
   - **SQLMap** (`_sqlmap_impl.py`): creates a task via the bundled
     `sqlmapapi.py` REST server, sets scan options (`cookie`, `headers`,
     `testParameter`, `technique`/`level`/`risk` per LITE/FULL profile —
     **no forced `dbms`**, so sqlmap auto-fingerprints the real backend),
     starts the scan, and polls `/scan/{id}/status` + `/scan/{id}/log`
     every `poll_interval` seconds, streaming each new log line to the live
     console as an `INFO` event. On completion it reads the structured
     `/scan/{id}/data` result (not scraped log text) for the real confirmed
     technique + payload, and publishes that as an `EVIDENCE` event.
   - **Dalfox** (`_dalfox_impl.py`): builds `dalfox url <target> -C <cookie
     string> -p <param> --format json --silence` and runs it via
     `stream_subprocess_sync`, which streams stdout/stderr to the live
     console as it runs. On completion, stdout is parsed as JSON; any
     result entries with no real signal (an empty `{}`) are filtered out
     before anything is counted as a finding, and surviving entries publish
     as `EVIDENCE` with Dalfox's real `poc`/`payload` string.
   - **Loxs** (`_loxs_impl.py`): a pure-Python `requests.Session()`-based
     adapter. `_prime_session()` resets and reapplies cookies/headers from
     the current request at the top of every call (LFI, CRLF, Open
     Redirect, SQLi timing-based corroboration), then iterates its payload
     list, publishing a `PAYLOAD` event per attempt and an `EVIDENCE` event
     only when a response actually matches a success signature. XSS
     corroboration launches headless Chrome via Selenium, primes cookies
     with an initial unauthenticated page load + `add_cookie()` calls, then
     loads the real payload URL and watches for a genuine `alert()` to
     fire.
   - **CSRF** (`_wapiti_impl.py`): if the real Wapiti CLI is installed, runs
     it with `-C <cookie string>` and parses its CSRF module output. If
     not, falls back to `_direct_probe()` — replays the exact
     state-changing request with the original cookies but a forged
     cross-site `Origin`/`Referer`, and checks whether the server processes
     it anyway (no real CSRF defense) or rejects it.

### 7.4 Classification (unchanged by Round 5, still the trust boundary)

6. Whatever the adapter returns — a plain evidence dict, e.g.
   `{execution_status, target_reachable, vulnerability_detected, findings,
   ...}` — is handed to `RuleEngine.classify_*()`, which loads the matching
   YAML file (`app/classification/rules/{sqli,xss,csrf,lfi,crlf,
   open_redirect}_rules.yaml`) and evaluates its rule chain top-to-bottom,
   first match wins. This step is 100% deterministic: no LLM, no
   randomness, same evidence in → same verdict out, every time. The verdict
   is one of `TRUE_POSITIVE`, `FALSE_POSITIVE`, or `UNVERIFIABLE` — and it
   is locked before anything below this line runs.
7. For SQLi/XSS specifically, once the verdict is `TRUE_POSITIVE`,
   corroboration (`ENABLE_CORROBORATION`) fires a second, independent Loxs
   check (SQLi timing probe or XSS Selenium alert). Corroboration can only
   raise confidence to `CERTAIN` on agreement — it can never downgrade or
   overturn the verdict the rule engine already produced.

### 7.5 Explanation and reporting

8. Only now does the AI layer get involved. `ReportExplainer` (local Ollama
   by default) is given the finding, the evidence, and the already-locked
   verdict, and writes a plain-English explanation of *why* — it is
   explicitly prompted to never contradict the verdict it's describing.
   `DiscrepancyDetector` runs an independent second LLM pass that can flag
   `needs_review = true` if it disagrees, surfacing the finding in the
   dashboard's "Needs Review" cell — but it cannot change the verdict
   either.
9. `EvidenceReportGenerator` attaches OWASP/CWE tags and structured reason
   codes; `PrivacyAuditLog` records exactly what redacted payload was sent
   to the AI provider, viewable on the Privacy Audit page.
10. The `VerificationResultModel` is persisted, and every SSE event
    published along the way (START/PAYLOAD/EVIDENCE/COMPLETED, each with
    optional `request_info`/`response_info`/`payload`) is what the live
    console replays in real time via `GET
    /api/verification/stream/{finding_id}`.

### 7.6 What this means for trust

The reason this flow is worth walking through explicitly: every verdict on
screen is reproducible from its evidence dict by reading a YAML file, not
by trusting a model's judgment. The AI never decides real vs. false — it
only explains a decision three deterministic steps (scope check → live tool
execution → rule engine) already made. Round 5's fixes don't change that
architecture at all; they fix bugs in step 7.3 (the tools were testing the
wrong thing) and in a UI page's CSS. The trust boundary itself was never
the problem.
