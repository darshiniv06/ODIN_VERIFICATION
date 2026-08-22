import re
from typing import Dict, Any
from urllib.parse import urlparse, parse_qs, urlunparse
from app.models.finding import FindingModel
from app.models.verification_request import VerificationRequestModel
from app.config import settings

class Normalizer:
    @staticmethod
    def rewrite_target_host(url: str) -> str:
        """
        Rewrites a finding's host:port from the HOST-facing address (what an
        external scanner like ZAP/Burp saw when it ran against
        localhost:4280 / localhost:3000 from the operator's own machine) to
        the docker-compose SERVICE address that the verifier actually needs
        (dvwa:80 / juice-shop:3000, reachable over aegis-net).

        This one bit us for real this session: ODIN's backend runs inside
        the aegis-app container. "localhost" inside that container means
        the aegis-app container itself, not the host machine and not the
        dvwa/juice-shop containers -- so a finding ingested with a URL of
        "http://localhost:4280/..." (exactly what ZAP records, correctly,
        from the host's point of view) produces a genuine ECONNREFUSED when
        the verifier tries to reach it, even though DVWA is fully up and
        reachable from a browser on the host. Both sides are "right" about
        what localhost means for them; the bug is in carrying the host's
        meaning of that string into a process running on the other side of
        the network boundary. Rewriting at ingestion time (once, here) means
        every verifier downstream just sees an address that actually works,
        instead of every verifier needing to know about this translation.

        settings.TARGET_HOST_REWRITE_MAP is keyed by "host:port" (or bare
        "host" for a default-port match) exactly as it would appear in
        urlparse(...).netloc, so this only rewrites known aliases -- any
        other host (a real external target, or an address that's already a
        docker-compose service name) passes through untouched.
        """
        rewrite_map = getattr(settings, "TARGET_HOST_REWRITE_MAP", None)
        if not rewrite_map or not url:
            return url
        try:
            parsed = urlparse(url)
        except Exception:
            return url
        new_netloc = rewrite_map.get(parsed.netloc)
        if not new_netloc:
            return url
        return urlunparse(parsed._replace(netloc=new_netloc))

    @staticmethod
    def determine_vulnerability_type(title: str, cwe_id: int = None) -> str:
        """
        Maps a scanner vulnerability title or CWE ID to our standard taxonomy:
        SQL_INJECTION, XSS, CSRF, or UNKNOWN.
        """
        if cwe_id:
            if cwe_id == 89:
                return "SQL_INJECTION"
            elif cwe_id == 79:
                return "XSS"
            elif cwe_id == 352:
                return "CSRF"
            elif cwe_id in (22, 98):
                return "LFI"
            elif cwe_id == 601:
                return "OPEN_REDIRECT"
            elif cwe_id == 93:
                return "CRLF_INJECTION"

        title_lower = title.lower()
        if any(term in title_lower for term in ["sql injection", "sqli", "blind sql", "cwe-89"]):
            return "SQL_INJECTION"
        elif any(term in title_lower for term in ["cross-site scripting", "cross site scripting", "xss", "cwe-79", "reflected xss", "stored xss"]):
            return "XSS"
        elif any(term in title_lower for term in ["cross-site request forgery", "cross site request forgery", "csrf", "xsrf", "cwe-352"]):
            return "CSRF"
        elif any(term in title_lower for term in ["local file inclusion", "lfi", "path traversal", "directory traversal", "cwe-22", "cwe-98", "file inclusion"]):
            return "LFI"
        elif any(term in title_lower for term in ["open redirect", "url redirection", "unvalidated redirect", "cwe-601"]):
            return "OPEN_REDIRECT"
        elif any(term in title_lower for term in ["crlf injection", "crlf", "header injection", "http response splitting", "cwe-93"]):
            return "CRLF_INJECTION"

        return "UNKNOWN"

    @classmethod
    def normalize_finding(cls, raw_finding: Dict[str, Any], finding_serial: int) -> FindingModel:
        """
        Creates a FindingModel database object from raw parsed finding dict.
        """
        title = raw_finding.get("title", "Unknown Alert")
        
        # Determine CWE ID if present in raw data
        cwe_id = None
        raw_metadata = raw_finding.get("raw_finding", {})
        if isinstance(raw_metadata, dict):
            # ZAP Alert CWE structure (defensively handle both dict and str alert keys)
            alert_val = raw_metadata.get("alert")
            cwe_id_val = None
            if isinstance(alert_val, dict):
                cwe_id_val = alert_val.get("cweid")
            elif isinstance(alert_val, str):
                cwe_id_val = raw_metadata.get("cweid")
            else:
                cwe_id_val = raw_metadata.get("cweid")
                
            if cwe_id_val:
                try:
                    cwe_id = int(cwe_id_val)
                except ValueError:
                    pass

        vuln_type = cls.determine_vulnerability_type(title, cwe_id)
        finding_id = raw_finding.get("finding_id") or f"F-{finding_serial:03d}"
        target_url = cls.rewrite_target_host(raw_finding.get("url", ""))

        return FindingModel(
            finding_id=finding_id,
            scanner=raw_finding.get("scanner", "Unknown"),
            vulnerability_type=vuln_type,
            title=title,
            severity=raw_finding.get("severity", "Medium"),
            confidence=raw_finding.get("confidence", "Medium"),
            url=target_url,
            method=raw_finding.get("method", "GET"),
            parameter=raw_finding.get("parameter", ""),
            headers=raw_finding.get("headers", {}),
            cookies=raw_finding.get("cookies", {}),
            body=raw_finding.get("body", ""),
            evidence=raw_finding.get("evidence", ""),
            raw_finding=raw_finding.get("raw_finding", {})
        )

    @staticmethod
    def create_verification_request(finding: FindingModel) -> VerificationRequestModel:
        """
        Builds a standard VerificationRequestModel from a FindingModel.
        Extracts query parameters from URL if present.
        """
        import json
        parsed_url = urlparse(finding.url)
        query_params = {}
        if parsed_url.query:
            # Parse query parameters from url into simple key-value dict
            parsed_qs = parse_qs(parsed_url.query)
            query_params = {k: v[0] for k, v in parsed_qs.items()}

        body_params = {}
        is_json = False
        if finding.method == "POST" and finding.body:
            body_stripped = finding.body.strip()
            if body_stripped.startswith("{") and body_stripped.endswith("}"):
                try:
                    body_params = json.loads(finding.body)
                    is_json = True
                except Exception:
                    pass
            
            if not is_json and "=" in finding.body:
                # Simple form body parameter parser (handles x-www-form-urlencoded)
                try:
                    parsed_qs = parse_qs(finding.body)
                    body_params = {k: v[0] for k, v in parsed_qs.items()}
                except Exception:
                    pass

        # Setup standard authentication context placeholders if any
        auth_context = {
            "authorized": True,
            "session_required": bool(finding.cookies)
        }

        # Formulate original request text summary for UI display
        orig_req = f"{finding.method} {parsed_url.path or '/'}"
        if parsed_url.query:
            orig_req += f"?{parsed_url.query}"
        orig_req += " HTTP/1.1\nHost: " + (parsed_url.netloc or "localhost")
        
        headers = finding.headers or {}
        if is_json and not any(k.lower() == "content-type" for k in headers.keys()):
            headers = {**headers, "Content-Type": "application/json"}

        for k, v in headers.items():
            orig_req += f"\n{k}: {v}"
        if finding.cookies:
            cookie_str = "; ".join([f"{k}={v}" for k, v in finding.cookies.items()])
            orig_req += f"\nCookie: {cookie_str}"
        if finding.body:
            orig_req += f"\n\n{finding.body}"

        return VerificationRequestModel(
            finding_id=finding.finding_id,
            vulnerability_type=finding.vulnerability_type,
            target_url=finding.url,
            http_method=finding.method,
            query_parameters=query_params,
            body_parameters=body_params,
            headers=headers,
            cookies=finding.cookies or {},
            authentication_context=auth_context,
            original_request=orig_req,
            scanner_evidence=finding.evidence,
            verification_metadata={"parameter": finding.parameter}
        )
