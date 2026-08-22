# Advanced Sample Input — `sample_scanner_findings_advanced.json`

12 findings covering every verification path in the system (SQLi, XSS,
CSRF, LFI, Open Redirect, CRLF), plus 4 deliberately planted false
positives to prove the pipeline actually catches bad scanner claims instead
of rubber-stamping them, plus 2 entries that exercise the POST-body code
path instead of query-string parameters. This supersedes
`sample_scanner_findings.json` as the more thorough test input — keep both
around, but use this one when you actually want to validate the pipeline
end to end.

## Required setup before uploading this file

1. **Run docker-compose so DVWA and Juice Shop are actually reachable at
   the hostnames used below** (`dvwa`, `juice-shop`) — these are
   docker-compose service names, resolvable from inside the `aegis-app`
   container's network, not from your host machine's browser.
2. **Get a real DVWA session cookie.** Log into DVWA in a browser, open dev
   tools → Application/Storage → Cookies, copy the `PHPSESSID` value, and
   replace every `REPLACE_WITH_YOUR_DVWA_SESSION_COOKIE` in this file with
   it. As of Round 5, cookies are actually forwarded to every tool now — a
   stale or placeholder cookie will produce a *confidently wrong* result
   (the tool reaches an unauthenticated/login page and correctly concludes
   "not vulnerable," which reads as a false negative on a real bug) instead
   of the old silent no-op behavior.
3. **Set DVWA's security level to "low"** (DVWA Security page) — every
   `dvwa` finding below assumes this. Cookies alone aren't enough; DVWA
   gates its vulnerable code paths behind this setting independently of
   auth.
4. Upload the file via the "Upload Scan" button — the frontend auto-detects
   a flat JSON array as ZAP-compatible and routes all 12 findings through
   in one ingest (this was the "only 1 of 8 findings ingested" bug fixed
   earlier — confirm you see "12" findings after upload, not 1).

## What each finding is for, and what you should see

| ID | Tests | Expected verdict | Why |
|---|---|---|---|
| `F-SQLI-001` | SQLMap, GET query param | `TRUE_POSITIVE` | DVWA's classic `sqli` page, `id` param, low security — genuinely injectable |
| `F-SQLI-002` | SQLMap, blind/time-based | `TRUE_POSITIVE` | DVWA's `sqli_blind` page — same param, blind technique |
| `F-SQLI-003` | SQLMap, **POST body param** | `TRUE_POSITIVE` or `UNVERIFIABLE`* | Exercises `body_parameters` → sqlmap's `data` option, not just query-string handling |
| `F-XSS-001` | Dalfox, GET query param | `TRUE_POSITIVE` | DVWA's `xss_r` page, classic reflected XSS |
| `F-XSS-002` | Dalfox, **POST body param** | `TRUE_POSITIVE` or `UNVERIFIABLE`* | Same sink as F-XSS-001, submitted via POST body instead — exercises Dalfox's `-d`/body path |
| `F-XSS-CORR-001` | Dalfox + Loxs corroboration | `FALSE_POSITIVE` | **Planted.** Points at the *blind* SQLi page (`sqli_blind`), not an XSS-vulnerable one — should NOT confirm. (An earlier version of this file pointed this at the **non-blind** `sqli` page instead — that was a mistake in this sample data, not a pipeline bug: DVWA's non-blind `sqli` page genuinely echoes the raw `id` value unescaped as `"ID: {$id}"`, so it really is reflectively XSS-vulnerable too, and a tool correctly confirming `TRUE_POSITIVE` there is doing its job right, not rubber-stamping. `sqli_blind` only ever prints a fixed "User ID exists"/"User ID is MISSING" message and never reflects the raw parameter, which is what actually makes it a valid planted-FP target.) |
| `F-CSRF-001` | Wapiti / direct-probe fallback | `TRUE_POSITIVE` | DVWA's CSRF page genuinely has no anti-CSRF token |
| `F-CSRF-002` | Direct-probe fallback | `UNVERIFIABLE` (never `FALSE_POSITIVE`) | **Planted.** Deliberately invalid cookie — no real session to forge against, so the probe correctly refuses to guess rather than confirming or denying |
| `F-LFI-001` | Loxs LFI | `TRUE_POSITIVE` | DVWA's `fi` page, `page` param, classic path traversal |
| `F-OPENREDIRECT-001` | Loxs Open Redirect | `TRUE_POSITIVE` | Juice Shop's `/redirect` genuinely forwards to the `to` param unchecked (whitelisted-URL quirk aside — see note below) |
| `F-OPENREDIRECT-002` | Loxs Open Redirect | Same as `F-OPENREDIRECT-001` | **Planted for reproducibility.** Identical target, run twice — verdict should be stable across runs, not flip-flop |
| `F-CRLF-001` | Loxs CRLF | Depends on DVWA version/patch level | DVWA's `set-lang.php` — some DVWA builds patched this; a `FALSE_POSITIVE` here is plausible and correct, not necessarily a bug |

\* `F-SQLI-003` and `F-XSS-002` are new POST-body test cases added in this
version specifically because every finding in the original sample file was
GET-only — the `body_parameters` code path (sqlmap's `data` option,
Dalfox's `-d` flag) had never actually been exercised end-to-end by any
provided sample input before. If either comes back `UNVERIFIABLE`, check
whether DVWA's login page structure matches the assumed field names
(`username`/`password`/`Login`) for your DVWA version before assuming it's
a pipeline bug.

## On `F-OPENREDIRECT-001`/`002`

Juice Shop's actual redirect-allowlist behavior can vary by version — if
both consistently come back `FALSE_POSITIVE`, that's likely correct
behavior (the target validates the destination domain), not a bug. This is
flagged as a known open item in `PROJECT_STATUS.md` §4 — not independently
confirmed against Juice Shop's redirect-check source, but the classification
looks internally consistent (same verdict on the same target, every time,
which is the property `F-OPENREDIRECT-002` is specifically checking for).

## Confirming your server actually picked up the latest code

Before troubleshooting an unexpected verdict, hit `GET /api/health` and
check the `build_marker` field — it should read
`"round5-cookie-forwarding+dbms-autofingerprint+dalfox-json-scan"` or newer.
If it's missing or older, your running server/container has not picked up
the latest code — rebuild and restart it (editing files or unzipping a new
archive does not hot-reload a running process) before re-testing.
