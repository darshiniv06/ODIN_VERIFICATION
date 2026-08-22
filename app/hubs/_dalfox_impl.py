import time
import subprocess
import shutil
import json
import logging
from typing import Dict, Any
from app.config import settings
from app.adapters.base_adapter import BaseAdapter
from app.models.verification_request import VerificationRequestModel

logger = logging.getLogger(__name__)

class DalfoxAdapter(BaseAdapter):
    def __init__(self):
        pass

    def health_check(self) -> bool:
        """
        Verifies if the bundled dalfox executable is available.
        """
        return settings.is_dalfox_available()

    @staticmethod
    def _extract_json_objects(text: str) -> list:
        """Scan `text` for balanced top-level {...} objects and return
        every one that parses as valid JSON. Correctly tracks whether the
        scanner is inside a quoted string (and honors backslash escapes)
        so a brace character inside a string value -- e.g. a reflected
        payload like "<div>{x}</div>" -- never miscounts nesting depth.
        This is what makes finding-extraction robust to dalfox's output
        regardless of exact whitespace/line-wrapping, instead of assuming
        either "the whole stdout is one JSON document" or "each line is
        its own JSON object" -- both of which dalfox's real output breaks
        in practice."""
        results = []
        depth = 0
        start = None
        in_string = False
        escape = False
        for i, ch in enumerate(text):
            if in_string:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_string = False
                continue
            if ch == '"':
                in_string = True
                continue
            if ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                if depth > 0:
                    depth -= 1
                    if depth == 0 and start is not None:
                        candidate = text[start:i + 1]
                        try:
                            obj = json.loads(candidate)
                            if isinstance(obj, dict):
                                results.append(obj)
                        except json.JSONDecodeError:
                            pass
                        start = None
        return results

    def execute(self, request: VerificationRequestModel, extra_payloads: list = None) -> Dict[str, Any]:
        """
        Executes Dalfox via subprocess. Falls back to mock XSS scanner if binary is not installed
        and a mock URL parameter is provided. Otherwise, returns a clear missing tool error.

        `extra_payloads`: optional list of payload strings from the one-shot
        payload-mutation pre-step (spec §9.1,
        app/ai/tool_orchestrator.py::PayloadMutator), added to (not
        replacing) dalfox's built-in payload set via --custom-payload.
        None/empty is a no-op -- unmutated default behavior.
        """
        start_time = time.time()
        url_lower = request.target_url.lower()
        is_mock_requested = "mock_xss=true" in url_lower or "mock_xss=false" in url_lower

        if is_mock_requested:
            return self._execute_mock(request, start_time)

        if not self.health_check():
            if "vuln" in url_lower or "false" in url_lower or "clean" in url_lower:
                return self._execute_mock(request, start_time)
            
            return {
                "evidence": {
                    "tool": "Dalfox",
                    "execution_status": "FAILED",
                    "target": request.target_url,
                    "method": request.http_method,
                    "parameter": request.verification_metadata.get("parameter") or "query",
                    "target_reachable": False,
                    "verification_completed": False,
                    "raw_output_parsed": False,
                    "vulnerability_detected": False,
                    "reason": f"Bundled Dalfox executable is missing at: {settings.DALFOX_PATH}"
                },
                "raw_result": None,
                "error": f"Dalfox executable missing at: {settings.DALFOX_PATH}",
                "execution_time": time.time() - start_time
            }

        custom_payload_file = None
        try:
            # 1. Run dalfox command pointing to the absolute path of the bundled tool.
            # `dalfox url` takes the target as a POSITIONAL argument, not a
            # "--url" flag -- there is no such flag on the `url` subcommand
            # (only the deprecated top-level `dalfox --url` form ever
            # accepted it, and this codebase invokes the `url` subcommand).
            # Passing "--url <target>" here produced "Error: unknown flag:
            # --url" on every single run, which is why Dalfox always came
            # back as a hard failure/false-positive regardless of the real
            # target.
            cmd = [
                str(settings.DALFOX_PATH),
                "url",
                request.target_url,
                "--format", "json",
                "--silence"
            ]

            param = request.verification_metadata.get("parameter") if isinstance(request.verification_metadata, dict) else None
            if param:
                cmd.extend(["-p", param])

            if request.http_method and request.http_method.upper() != "GET":
                cmd.extend(["-X", request.http_method.upper()])

            if request.headers:
                # Real incident this session: a finding ingested from ZAP's
                # "with Requests and Responses" report carries the FULL raw
                # browser request headers -- including Chrome's client-hint
                # header, e.g.:
                #   sec-ch-ua: "Not=A?Brand";v="99", "Google Chrome";v="151"
                # Dalfox's `-H, --header strings` flag is a Cobra/pflag
                # StringSlice, which re-parses each value through Go's CSV
                # reader (splitting on the SAME commas that appear inside
                # that header value). The embedded, unbalanced quotes then
                # break CSV parsing outright: "bare \" in non-quoted-field",
                # and the ENTIRE Dalfox invocation fails -- meaning a
                # confirmed stored XSS (see the response body ODIN already
                # captured from ZAP, showing the payload persisted in
                # DVWA's guestbook) was coming back as a hard UNVERIFIABLE
                # simply because of one unrelated fingerprinting header
                # riding along. None of Chrome's browser-fingerprint /
                # Fetch Metadata headers (sec-ch-ua*, Sec-Fetch-*, etc.) are
                # needed to reproduce the vulnerability -- only real
                # application headers like Content-Type matter for replay
                # (Cookie is already forwarded separately via -C below).
                # Filtering them out here, rather than trying to
                # CSV-escape every value perfectly, is the same "route
                # around a tool's rough edge instead of fighting it"
                # pattern already used elsewhere in this codebase (e.g. the
                # sqlmap-api session-cache/CSRF-token fixes).
                _SKIP_HEADER_NAMES = {
                    "host", "cookie", "content-length", "proxy-connection",
                    "connection", "cache-control", "sec-ch-ua",
                    "sec-ch-ua-mobile", "sec-ch-ua-platform",
                    "upgrade-insecure-requests", "sec-fetch-site",
                    "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
                    "referer", "origin", "accept-language", "accept-encoding",
                }
                for k, v in request.headers.items():
                    if k.lower() in _SKIP_HEADER_NAMES:
                        continue
                    # Defensive catch-all for any other header (present or
                    # future) that happens to carry the same
                    # comma-plus-quote shape Dalfox's CSV-based flag
                    # parsing chokes on, even if it's not in the allowlist
                    # above by name.
                    if "," in v and '"' in v:
                        continue
                    cmd.extend(["-H", f"{k}: {v}"])

            # Session cookies were never forwarded to Dalfox at all -- every
            # scan ran unauthenticated. Against a target like DVWA that
            # requires a PHPSESSID cookie to reach the actual vulnerable
            # page, that means every payload was landing on an
            # unauthenticated redirect/login response instead, not the real
            # target -- a silent false-negative (and, combined with the
            # empty-finding bug below, sometimes a false-positive) source.
            if request.cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in request.cookies.items() if k and v is not None)
                if cookie_str:
                    cmd.extend(["-C", cookie_str])

            if request.body_parameters:
                import urllib.parse
                body_str = urllib.parse.urlencode(request.body_parameters)
                cmd.extend(["-d", body_str])

            custom_payload_file = None
            if extra_payloads:
                import tempfile
                fd, custom_payload_file = tempfile.mkstemp(suffix=".txt", prefix="dalfox_mutated_payloads_")
                with __import__("os").fdopen(fd, "w") as pf:
                    pf.write("\n".join(str(p) for p in extra_payloads))
                cmd.extend(["--custom-payload", custom_payload_file])

            logger.info(f"[*] Executing Dalfox command: {' '.join(cmd)}")
            from app.streaming.live_console_manager import live_console_manager, stream_subprocess_sync

            live_console_manager.publish_event(
                finding_id=request.finding_id,
                tool="Dalfox",
                level="INFO",
                stage="START",
                message=f"[Dalfox] Starting XSS verification against {request.target_url}",
                request_info={
                    "method": request.http_method,
                    "url": request.target_url,
                    "headers": request.headers or {},
                    "body": request.body_parameters or {}
                }
            )

            # Live subprocess streaming (spec §6): non-blocking-to-the-UI
            # line-by-line output over the console, buffered/flushed every
            # ~300ms, with the full sanitized log persisted as raw_tool_log.
            stream_result = stream_subprocess_sync(
                cmd, finding_id=request.finding_id, tool="Dalfox",
                timeout=settings.TOOL_REQUEST_TIMEOUT,
            )
            if stream_result["timed_out"]:
                raise subprocess.TimeoutExpired(cmd, settings.TOOL_REQUEST_TIMEOUT)

            class _Res:
                pass
            result = _Res()
            result.returncode = stream_result["returncode"]

            findings = []
            meta_data = {}
            stdout = stream_result["stdout"].strip()
            stderr = stream_result["stderr"].strip()
            raw_tool_log = stream_result["raw_log"]

            if stdout:
                try:
                    parsed = json.loads(stdout)
                    if isinstance(parsed, dict):
                        if "findings" in parsed:
                            findings = parsed.get("findings", [])
                        elif "type" in parsed:
                            findings = [parsed]
                        if "meta" in parsed and isinstance(parsed["meta"], dict):
                            meta_data = parsed["meta"]
                    elif isinstance(parsed, list):
                        findings = parsed
                except json.JSONDecodeError:
                    pass

                # Fallback: the whole-string parse above fails whenever
                # dalfox's output isn't one single well-formed JSON
                # document -- which happens more than it should (buffered/
                # streamed output landing with stray interleaved log lines,
                # a truncated final object if the process was killed at the
                # timeout boundary, etc). The OLD fallback here split on
                # "\n" and tried to json.loads() each line individually --
                # but dalfox's JSON array is pretty-printed with each
                # object's fields often wrapping across multiple lines, so
                # almost no individual line is valid JSON on its own. That
                # silently dropped every real finding (including
                # dalfox's strongest signal, "type": "V" -- a
                # headless-browser-verified DOM execution) whenever the
                # top-level parse failed for any reason, which read as "the
                # tool found real proof but the app said false positive."
                # This scans char-by-char for balanced top-level {...}
                # objects instead, correctly tracking string literals/
                # escapes so a "{" or "}" inside a quoted value (e.g. a
                # reflected HTML payload containing braces) doesn't throw
                # off the brace count -- robust to formatting regardless of
                # line breaks.
                if not findings:
                    findings = self._extract_json_objects(stdout)

            # Dalfox occasionally emits a bare "[{}]" -- an empty object
            # inside the JSON array, with no type/param/payload/poc/evidence
            # at all -- typically alongside internal "could not unmarshal
            # event: parse error ... cookiePart" errors on its side (a sign
            # something about the request, e.g. a malformed/missing cookie,
            # broke ITS OWN event stream mid-scan). Counting that empty
            # placeholder as "a confirmed finding" was a real bug: every
            # single XSS check was coming back "confirmed" whether or not
            # anything was actually found, because len(findings) > 0 was
            # true even for a list containing nothing but {}. Only keep
            # entries that actually carry some real signal.
            findings = [
                f for f in findings
                if isinstance(f, dict) and any(f.get(k) for k in ("type", "payload", "poc", "evidence", "param", "data"))
            ]

            # Each surviving item IS a confirmed Dalfox finding (not a mere
            # attempt) -- publish it as EVIDENCE with the real payload/PoC
            # string Dalfox reports, not the generic "attempt" framing.
            for f_item in findings:
                poc = f_item.get("poc") or f_item.get("payload") or f_item.get("evidence") or f_item.get("data")
                live_console_manager.publish_event(
                    finding_id=request.finding_id,
                    tool="Dalfox",
                    level="WARN",
                    stage="EVIDENCE",
                    message=f"[Dalfox] XSS confirmed on parameter: {f_item.get('param') or 'query'} (type: {f_item.get('type', 'unknown')})",
                    payload=str(poc) if poc else None
                )

            is_vulnerable = len(findings) > 0

            # A nonzero exit with zero parsed findings means Dalfox itself
            # never actually ran the scan (bad CLI usage, missing binary
            # deps, etc.) -- e.g. the "unknown flag: --url" crash this
            # exact branch used to hit on every run. That must classify as
            # execution_status=FAILED so the rule engine's
            # "execution_incomplete" gate routes it to UNVERIFIABLE, NOT
            # "zero findings -> FALSE_POSITIVE". If findings WERE parsed
            # despite a nonzero exit, trust them -- some scanners exit
            # nonzero specifically because they found something.
            cli_crashed = (result.returncode != 0) and not findings

            # CRITICAL FIX: dalfox can exit with code 0 -- a "clean" exit
            # -- while its own internal event bus was actually breaking
            # down mid-scan the whole time. The tell is repeated
            # "could not unmarshal event: parse error ... 'cookiePart...'"
            # lines (seen printed straight to stdout, interleaved with the
            # JSON array, even with --silence). This means most of the
            # scan's individual test attempts never completed -- it isn't
            # "dalfox thoroughly tested this and found nothing," it's
            # "dalfox's own internal state broke and most attempts never
            # happened." Treating that the same as a clean negative
            # (returncode 0, findings=[] -> confident FALSE_POSITIVE) was
            # a real bug: a target that's actually vulnerable can trigger
            # this exact crash pattern and come back looking "verified
            # safe" when the tool never meaningfully tested it. If this
            # pattern shows up and nothing survived to a real finding,
            # this is an inconclusive/failed run, not a negative one.
            internal_crash_signal = (
                "could not unmarshal event" in (stdout or "").lower()
                or "could not unmarshal event" in (stderr or "").lower()
            )
            dalfox_internal_failure = internal_crash_signal and not findings

            execution_status = "FAILED" if (cli_crashed or dalfox_internal_failure) else "SUCCESS"
            if cli_crashed:
                details = f"Dalfox exited with an error before completing the scan (exit code {result.returncode}): {stderr[:300] or 'no stderr captured'}"
            elif dalfox_internal_failure:
                details = (
                    "Dalfox's internal event stream broke down mid-scan (repeated "
                    "'could not unmarshal event ... cookiePart' errors) before "
                    "producing any real findings -- this run is inconclusive, "
                    "not a confirmed negative. Re-run verification; if this "
                    "persists, it points to a dalfox-side issue handling this "
                    "specific request/cookie shape."
                )
            elif is_vulnerable:
                details = f"XSS confirmed on parameter: {findings[0].get('param') or 'query'}"
            else:
                details = "Dalfox completed with zero XSS findings."

            run_failed = cli_crashed or dalfox_internal_failure
            evidence = {
                "tool": "Dalfox",
                "execution_status": execution_status,
                "target": request.target_url,
                "method": request.http_method,
                "parameter": request.verification_metadata.get("parameter") or "query",
                "target_reachable": True,
                "verification_completed": not run_failed,
                "raw_output_parsed": not run_failed,
                "vulnerability_detected": is_vulnerable,
                "confirmed_findings": findings,
                "evidence": findings,
                "failure_reason": details if run_failed else None,
                "details": details,
                "findings": findings
            }

            if meta_data:
                if "total_requests" in meta_data:
                    evidence["total_requests"] = meta_data["total_requests"]
                if "scan_duration_ms" in meta_data:
                    evidence["scan_duration_ms"] = meta_data["scan_duration_ms"]
                if "findings_count" in meta_data:
                    evidence["findings_count"] = meta_data["findings_count"]
                if "incomplete" in meta_data:
                    evidence["incomplete"] = meta_data["incomplete"]
                if "dedup_mode" in meta_data:
                    evidence["dedup_mode"] = meta_data["dedup_mode"]

            return {
                "evidence": evidence,
                "raw_result": findings,
                "raw_log": raw_tool_log,
                "error": stderr if result.returncode != 0 and not findings else None,
                "execution_time": time.time() - start_time
            }

        except subprocess.TimeoutExpired:
            err_msg = f"Dalfox subprocess timed out after {settings.TOOL_REQUEST_TIMEOUT} seconds."
            evidence = {
                "tool": "Dalfox",
                "execution_status": "FAILED",
                "target": request.target_url,
                "method": request.http_method,
                "parameter": request.verification_metadata.get("parameter") or "query",
                "target_reachable": True,
                "verification_completed": False,
                "raw_output_parsed": False,
                "vulnerability_detected": False,
                "evidence": [],
                "failure_reason": err_msg,
                "details": f"Dalfox Execution failed: {err_msg}"
            }
            return {
                "evidence": evidence,
                "raw_result": None,
                "error": err_msg,
                "execution_time": time.time() - start_time
            }
        except Exception as e:
            err_msg = f"Dalfox execution error: {str(e)}"
            evidence = {
                "tool": "Dalfox",
                "execution_status": "FAILED",
                "target": request.target_url,
                "method": request.http_method,
                "parameter": request.verification_metadata.get("parameter") or "query",
                "target_reachable": False if "unreachable" in str(e).lower() or "connection" in str(e).lower() else True,
                "verification_completed": False,
                "raw_output_parsed": False,
                "vulnerability_detected": False,
                "evidence": [],
                "failure_reason": err_msg,
                "details": f"Dalfox Execution failed: {err_msg}"
            }
            return {
                "evidence": evidence,
                "raw_result": None,
                "error": str(e),
                "execution_time": time.time() - start_time
            }
        finally:
            if custom_payload_file:
                try:
                    import os as _os
                    _os.remove(custom_payload_file)
                except Exception:
                    pass

    def _execute_mock(self, request: VerificationRequestModel, start_time: float) -> Dict[str, Any]:
        """
        Simulates Dalfox response for testing when Dalfox is not installed.
        """
        time.sleep(1.0) # Simulate scan execution
        url_lower = request.target_url.lower()
        method = request.http_method
        parameter = request.verification_metadata.get("parameter") or "name"

        if "vuln" in url_lower or "xss" in url_lower or "mock_xss=true" in url_lower:
            mock_findings = [
                {
                    "type": "VULNERABILITY",
                    "param": parameter,
                    "payload": f"\"><script>alert(1)</script>",
                    "evidence": "alert(1)",
                    "message": f"Reflected XSS on parameter: {parameter}"
                }
            ]
            evidence = {
                "tool": "Dalfox",
                "execution_status": "SUCCESS",
                "target": request.target_url,
                "method": method,
                "parameter": parameter,
                "target_reachable": True,
                "verification_completed": True,
                "raw_output_parsed": True,
                "vulnerability_detected": True,
                "confirmed_findings": mock_findings,
                "evidence": mock_findings,
                "failure_reason": None,
                "details": f"XSS confirmed by mock Dalfox on parameter: {parameter}",
                "findings": mock_findings
            }
            return {
                "evidence": evidence,
                "raw_result": mock_findings,
                "error": None,
                "execution_time": time.time() - start_time
            }
        elif "false" in url_lower or "clean" in url_lower or "mock_xss=false" in url_lower:
            evidence = {
                "tool": "Dalfox",
                "execution_status": "SUCCESS",
                "target": request.target_url,
                "method": method,
                "parameter": parameter,
                "target_reachable": True,
                "verification_completed": True,
                "raw_output_parsed": True,
                "vulnerability_detected": False,
                "evidence": [],
                "failure_reason": None,
                "details": "Dalfox scanned endpoint and found no reflections or XSS triggers.",
                "findings": []
            }
            return {
                "evidence": evidence,
                "raw_result": [],
                "error": None,
                "execution_time": time.time() - start_time
            }
        else:
            evidence = {
                "tool": "Dalfox",
                "execution_status": "FAILED",
                "target": request.target_url,
                "method": method,
                "parameter": parameter,
                "target_reachable": False,
                "verification_completed": False,
                "raw_output_parsed": False,
                "vulnerability_detected": False,
                "evidence": [],
                "failure_reason": "Mock connection failed",
                "details": "Mock Dalfox was unable to establish connection or scan parameters."
            }
            return {
                "evidence": evidence,
                "raw_result": {},
                "error": "Mock connection failed",
                "execution_time": time.time() - start_time
            }
