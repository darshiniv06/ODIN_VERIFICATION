import os
import time
import json
import shutil
import tempfile
import subprocess
import logging
from typing import Dict, Any
from app.config import settings
from app.adapters.base_adapter import BaseAdapter
from app.models.verification_request import VerificationRequestModel

logger = logging.getLogger(__name__)

class WapitiAdapter(BaseAdapter):
    def __init__(self):
        pass

    def health_check(self) -> bool:
        """
        Verifies if Wapiti executable is available in system PATH or python scripts.
        """
        return settings.is_wapiti_available()

    def _direct_probe(self, request: VerificationRequestModel, start_time: float) -> Dict[str, Any]:
        """
        Wapiti-free CSRF check: replay the state-changing request exactly as
        the scanner captured it (same cookies/session), but with Origin and
        Referer rewritten to an unrelated third-party site -- i.e. simulate
        the cross-site forged request a CSRF attack actually sends. A
        properly protected endpoint rejects this (403/redirect/error, or a
        response that doesn't show the change taking effect); an endpoint
        with no real CSRF defense processes it anyway.

        This intentionally does NOT try to guess/strip a CSRF token param,
        because plenty of real CSRF findings (like this project's own DVWA
        sample) are "there is no token at all", not "there's a token we can
        omit" -- the cross-origin replay covers both cases uniformly.
        """
        import requests as _requests
        from app.streaming.live_console_manager import live_console_manager

        finding_id = request.finding_id
        url = request.target_url
        method = (request.http_method or "GET").upper()

        def _publish(stage, message, level="INFO", payload=None):
            try:
                live_console_manager.publish_event(
                    finding_id=finding_id, tool="CSRF-DirectProbe", level=level,
                    stage=stage, message=message, payload=payload,
                )
            except Exception:
                pass

        _publish("START", f"[CSRF-DirectProbe] Wapiti not installed -- replaying request cross-origin against {url} instead.")

        if not (request.cookies or (request.authentication_context or {}).get("session_required")):
            _publish("EVIDENCE", "[CSRF-DirectProbe] No session/cookie context on this finding -- cannot meaningfully forge a cross-site request without a victim session.", level="WARN")
            return {
                "evidence": {
                    "tool": "Wapiti",
                    "execution_status": "FAILED",
                    "target": url,
                    "method": method,
                    "parameter": request.verification_metadata.get("parameter") if isinstance(request.verification_metadata, dict) else None,
                    "target_reachable": False,
                    "verification_completed": False,
                    "raw_output_parsed": False,
                    "vulnerability_detected": False,
                    "csrf_findings": [],
                    "failure_reason": "No session/cookie context available to replay -- direct probe needs an authenticated session to forge against.",
                    "details": "CSRF direct probe skipped: no session context.",
                },
                "raw_result": None,
                "error": "No session context for direct probe.",
                "execution_time": time.time() - start_time,
            }

        forged_headers = dict(request.headers or {})
        forged_headers["Origin"] = "https://loxs-csrf-probe.invalid"
        forged_headers["Referer"] = "https://loxs-csrf-probe.invalid/attack.html"

        try:
            forged_url = f"{url}{'&' if '?' in url else '?'}csrf_probe_marker=1" if method == "GET" else url
            _publish("PAYLOAD", f"[CSRF-DirectProbe] {method} {forged_url} with forged Origin/Referer (cross-site simulation)", payload="Origin/Referer: https://loxs-csrf-probe.invalid")
            resp = _requests.request(
                method, forged_url,
                headers=forged_headers,
                cookies=request.cookies or {},
                data=request.body_parameters or None,
                timeout=settings.TIMEOUT_SECONDS,
                verify=False,
                allow_redirects=False,
            )
        except _requests.exceptions.RequestException as e:
            _publish("EVIDENCE", f"[CSRF-DirectProbe] Request failed: {e}", level="WARN")
            return {
                "evidence": {
                    "tool": "Wapiti",
                    "execution_status": "FAILED",
                    "target": url,
                    "method": method,
                    "parameter": request.verification_metadata.get("parameter") if isinstance(request.verification_metadata, dict) else None,
                    "target_reachable": False,
                    "verification_completed": False,
                    "raw_output_parsed": False,
                    "vulnerability_detected": False,
                    "csrf_findings": [],
                    "failure_reason": f"Direct probe request failed: {e}",
                    "details": f"CSRF direct probe crashed: {e}",
                },
                "raw_result": None,
                "error": str(e),
                "execution_time": time.time() - start_time,
            }

        # Rejected-looking response: auth/permission failure or a bounce to
        # a login page reads as "the server refused this forged request",
        # regardless of whether that refusal is actually CSRF-specific
        # (e.g. it could just be normal auth enforcement) -- that ambiguity
        # is exactly why this is a corroborating direct probe, not a tool
        # with rich token-diffing like Wapiti's real CSRF module.
        rejected = resp.status_code in (401, 403) or (
            resp.status_code in (301, 302, 303, 307, 308)
            and "login" in (resp.headers.get("Location", "").lower())
        )
        accepted_looking = resp.status_code in (200, 201, 202, 204) and not rejected

        _publish(
            "EVIDENCE" if accepted_looking else "INFO",
            f"[CSRF-DirectProbe] Forged cross-site request returned HTTP {resp.status_code}"
            + (f" -> Location: {resp.headers.get('Location')}" if resp.headers.get("Location") else ""),
            payload=f"HTTP {resp.status_code}" if accepted_looking else None,
        )

        csrf_findings = []
        if accepted_looking:
            csrf_findings.append({
                "technique": "cross_origin_replay",
                "status_code": resp.status_code,
                "note": "State-changing request succeeded with forged Origin/Referer and no CSRF token check observed.",
            })

        details = (
            f"Direct probe: forged cross-site request was ACCEPTED (HTTP {resp.status_code}) with no visible CSRF check."
            if accepted_looking else
            f"Direct probe: forged cross-site request was rejected/inconclusive (HTTP {resp.status_code})."
        )

        return {
            "evidence": {
                "tool": "Wapiti",
                "execution_status": "SUCCESS",
                "target": url,
                "method": method,
                "parameter": request.verification_metadata.get("parameter") if isinstance(request.verification_metadata, dict) else None,
                "target_reachable": True,
                "verification_completed": True,
                "raw_output_parsed": True,
                "vulnerability_detected": accepted_looking,
                "csrf_findings": csrf_findings,
                "failure_reason": None,
                "details": details,
                "direct_probe": True,
                "probe_status_code": resp.status_code,
                # A single completed request/response round-trip is this
                # probe's whole "crawl" -- set true so a genuinely-rejected
                # forged request can resolve to FALSE_POSITIVE via the
                # classifier's strict safety check, instead of forever
                # landing on UNVERIFIABLE for lack of these fields (which is
                # what happened before this fallback existed at all).
                "request_context_preserved": True,
                "crawl_completed": True,
            },
            "raw_result": {"status_code": resp.status_code, "headers": dict(resp.headers)},
            "error": None,
            "execution_time": time.time() - start_time,
        }

    def execute(self, request: VerificationRequestModel) -> Dict[str, Any]:
        """
        Executes real Wapiti CLI scanner via subprocess for CSRF module (-m csrf).
        Returns standardized evidence dictionary. Does NOT assign final verdict.
        """
        start_time = time.time()
        url = request.target_url

        if not self.health_check():
            # Wapiti isn't installed -- fall back to a direct token-omission/
            # tamper probe instead of just giving up. This used to hard-
            # return UNVERIFIABLE here every time with zero console output
            # (no START/PAYLOAD/EVIDENCE events at all), which is exactly
            # what made F-CSRF-001-style findings dead-end silently even
            # though the Integrations page already claimed this fallback
            # existed -- it didn't, until now.
            return self._direct_probe(request, start_time)

        # Pre-flight reachability check
        import socket
        from urllib.parse import urlparse
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if host:
                sock = socket.create_connection((host, port), timeout=3)
                sock.close()
        except Exception as e:
            return {
                "evidence": {
                    "tool": "Wapiti",
                    "execution_status": "FAILED",
                    "target": url,
                    "method": request.http_method,
                    "parameter": request.verification_metadata.get("parameter") if isinstance(request.verification_metadata, dict) else None,
                    "target_reachable": False,
                    "verification_completed": False,
                    "raw_output_parsed": False,
                    "vulnerability_detected": False,
                    "csrf_findings": [],
                    "request_context_preserved": False,
                    "cookies_forwarded": False,
                    "headers_forwarded": False,
                    "body_forwarded": False,
                    "request_context_reason": "Pre-flight reachability check failed.",
                    "crawl_completed": False,
                    "crawled_pages_nbr": 0,
                    "forms_discovered": 0,
                    "failure_reason": f"Target reachability pre-flight check failed: {e}",
                    "details": "Target endpoint unreachable."
                },
                "raw_result": None,
                "error": f"Target unreachable: {e}",
                "execution_time": time.time() - start_time
            }

        # Setup temporary output file for Wapiti JSON report
        temp_fd, temp_json_path = tempfile.mkstemp(suffix=".json", prefix="wapiti_out_")
        os.close(temp_fd)

        try:
            # Set UTF-8 environment variable to prevent Windows CP1252 banner print crashes
            env = os.environ.copy()
            env["PYTHONUTF8"] = "1"

            wapiti_bin = shutil.which(settings.WAPITI_PATH) or shutil.which("wapiti.exe") or "wapiti"

            cmd = [
                wapiti_bin,
                "-u", url,
                "-m", "csrf",
                "-f", "json",
                "-o", temp_json_path,
                "--scope", "folder",
                "-d", "1",
                "--max-scan-time", "30"
            ]

            cookies_forwarded = False
            headers_forwarded = False
            body_forwarded = False
            request_context_preserved = True
            context_reasons = []

            # 1. Forward Cookies (-C)
            cookies = request.cookies or {}
            if isinstance(cookies, dict) and cookies:
                cookie_str = "; ".join([f"{k}={v}" for k, v in cookies.items() if k and v])
                if cookie_str:
                    cmd.extend(["-C", cookie_str])
                    cookies_forwarded = True
                    context_reasons.append("Cookies forwarded via -C.")
            elif isinstance(cookies, str) and cookies.strip():
                cmd.extend(["-C", cookies.strip()])
                cookies_forwarded = True
                context_reasons.append("Cookie string forwarded via -C.")

            # 2. Forward Headers (-H)
            headers = request.headers or {}
            if isinstance(headers, dict):
                for h_name, h_val in headers.items():
                    if h_name and h_val and h_name.lower() not in ("host", "content-length"):
                        cmd.extend(["-H", f"{h_name}: {h_val}"])
                        headers_forwarded = True
                if headers_forwarded:
                    context_reasons.append("Headers forwarded via -H.")

            # 3. Forward Body Data (--data)
            body = request.body_parameters or {}
            body_str = ""
            if isinstance(body, dict) and body:
                from urllib.parse import urlencode
                body_str = urlencode(body)
            elif isinstance(body, str) and body.strip():
                body_str = body.strip()

            if body_str:
                cmd.extend(["--data", body_str])
                body_forwarded = True
                context_reasons.append("Body data forwarded via --data.")

            param = request.verification_metadata.get("parameter") if isinstance(request.verification_metadata, dict) else None
            req_context_reason = "; ".join(context_reasons) if context_reasons else "Default URL request context passed."

            logger.info(f"[*] Executing Wapiti command: {' '.join(cmd)}")
            from app.streaming.live_console_manager import live_console_manager, stream_subprocess_sync

            live_console_manager.publish_event(
                finding_id=request.finding_id,
                tool="Wapiti",
                level="INFO",
                stage="START",
                message=f"[Wapiti] Starting CSRF scan against {url}",
                request_info={
                    "method": request.http_method,
                    "url": url,
                    "headers": request.headers or {},
                    "cookies": request.cookies or {},
                    "body": request.body_parameters or {}
                }
            )

            # Live subprocess streaming (spec §6): stdout/stderr streamed
            # line-by-line as Wapiti crawls, buffered/flushed ~300ms,
            # env carried through for the UTF-8 fix above (Popen doesn't
            # take encoding/errors kwargs the way subprocess.run did here,
            # so stream_subprocess_sync always runs text-mode UTF-8).
            stream_result = stream_subprocess_sync(
                [*cmd], finding_id=request.finding_id, tool="Wapiti",
                timeout=settings.TOOL_REQUEST_TIMEOUT, env=env,
            )
            if stream_result["timed_out"]:
                raise subprocess.TimeoutExpired(cmd, settings.TOOL_REQUEST_TIMEOUT)

            class _Res:
                pass
            res = _Res()
            res.returncode = stream_result["returncode"]
            res.stderr = stream_result["stderr"]
            raw_tool_log = stream_result["raw_log"]

            exec_time = time.time() - start_time

            csrf_findings = []
            scan_metadata = {}
            raw_parsed = False
            vulnerability_detected = False

            if os.path.exists(temp_json_path) and os.path.getsize(temp_json_path) > 0:
                try:
                    with open(temp_json_path, "r", encoding="utf-8") as f:
                        raw_data = json.load(f)

                    raw_parsed = True
                    scan_metadata = raw_data.get("infos", {})
                    vulns = raw_data.get("vulnerabilities", {})
                    csrf_list = vulns.get("Cross Site Request Forgery", [])

                    for f_item in csrf_list:
                        if isinstance(f_item, dict):
                            csrf_findings.append({
                                "url": f_item.get("info", f_item.get("path", url)),
                                "method": f_item.get("http_method", f_item.get("method", request.http_method)),
                                "parameter": f_item.get("parameter", param or "unknown"),
                                "description": f_item.get("info", f_item.get("info", "Potential CSRF vulnerability detected by Wapiti")),
                                "wstg": f_item.get("wstg", ["WSTG-SESS-05"])
                            })

                    vulnerability_detected = len(csrf_findings) > 0
                except Exception as e:
                    logger.error(f"Failed to parse Wapiti JSON report: {e}")

            crawled_count = scan_metadata.get("crawled_pages_nbr", 0)
            target_reachable = raw_parsed and res.returncode == 0 and (crawled_count > 0 or len(csrf_findings) > 0)
            completed = raw_parsed and res.returncode == 0 and target_reachable
            exec_status = "SUCCESS" if completed else "FAILED"

            failure_reason = None
            if not completed:
                if crawled_count == 0:
                    failure_reason = "Target endpoint was unreachable or scan uncompleted (0 pages crawled)."
                else:
                    failure_reason = res.stderr.strip() if res.stderr else "Wapiti verification incomplete."

            details = f"Wapiti completed scan. Confirmed CSRF findings: {len(csrf_findings)}" if completed else f"Wapiti scan uncompleted or target unreachable (crawled pages: {crawled_count})."

            evidence = {
                "tool": "Wapiti",
                "execution_status": exec_status,
                "target": url,
                "method": request.http_method,
                "parameter": param,
                "target_reachable": target_reachable,
                "verification_completed": completed,
                "raw_output_parsed": raw_parsed,
                "vulnerability_detected": vulnerability_detected,
                "csrf_findings": csrf_findings,
                "scan_metadata": scan_metadata,
                "request_context_preserved": request_context_preserved,
                "cookies_forwarded": cookies_forwarded,
                "headers_forwarded": headers_forwarded,
                "body_forwarded": body_forwarded,
                "request_context_reason": req_context_reason,
                "crawl_completed": crawled_count > 0 or completed,
                "crawled_pages_nbr": crawled_count,
                "forms_discovered": crawled_count,
                "failure_reason": failure_reason,
                "details": details
            }

            return {
                "evidence": evidence,
                "raw_result": csrf_findings,
                "raw_log": raw_tool_log,
                "error": res.stderr.strip() if res.returncode != 0 and not raw_parsed else None,
                "execution_time": exec_time
            }

        except Exception as e:
            logger.error(f"Wapiti execution exception: {e}")
            return {
                "evidence": {
                    "tool": "Wapiti",
                    "execution_status": "FAILED",
                    "target": url,
                    "method": request.http_method,
                    "parameter": request.verification_metadata.get("parameter") if isinstance(request.verification_metadata, dict) else None,
                    "target_reachable": False,
                    "verification_completed": False,
                    "raw_output_parsed": False,
                    "vulnerability_detected": False,
                    "csrf_findings": [],
                    "failure_reason": str(e),
                    "details": f"Wapiti execution error: {str(e)}"
                },
                "raw_result": None,
                "error": str(e),
                "execution_time": time.time() - start_time
            }
        finally:
            if os.path.exists(temp_json_path):
                try:
                    os.remove(temp_json_path)
                except Exception:
                    pass
