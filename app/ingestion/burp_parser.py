import json
import base64
import xml.etree.ElementTree as ET
from typing import List, Dict, Any
from app.ingestion.base_parser import BaseParser

class BurpParser(BaseParser):
    def parse(self, raw_content: str) -> List[Dict[str, Any]]:
        findings = []
        
        # Strip leading whitespace/preamble text before first '<' if XML
        content_stripped = raw_content.strip()
        first_bracket = content_stripped.find("<")
        if first_bracket > 0:
            content_stripped = content_stripped[first_bracket:]

        if content_stripped.startswith("<") or "<?xml" in raw_content.lower() or "<issues" in raw_content.lower() or "<issue" in raw_content.lower() or "burpversion" in raw_content.lower():
            return self._parse_xml(content_stripped)

        try:
            data = json.loads(raw_content)
        except json.JSONDecodeError:
            return findings

        # Typically Burp JSON exports contain issues under "issues" key
        issues = []
        if isinstance(data, dict):
            if "issues" in data:
                issues = data["issues"]
            elif "issue" in data:
                issues = [data["issue"]]
            else:
                issues = [data] if "name" in data else []
        elif isinstance(data, list):
            issues = data

        for issue in issues:
            findings.extend(self._parse_issue(issue))

        return findings

    def _parse_issue(self, issue: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []
        
        protocol = issue.get("protocol", "http")
        raw_host = issue.get("host", "localhost")
        port = issue.get("port", "")
        path = issue.get("path", "")
        
        port_suffix = f":{port}" if port and str(port) not in ("80", "443", "") else ""
        if raw_host.startswith("http://") or raw_host.startswith("https://"):
            base_url = raw_host.rstrip("/")
        else:
            base_url = f"{protocol}://{raw_host}{port_suffix}".rstrip("/")
            
        url = f"{base_url}{path}" if path.startswith("/") else f"{base_url}/{path}"
        
        req_res_list = issue.get("requestresponse", [])
        if not isinstance(req_res_list, list):
            req_res_list = [req_res_list]
            
        method = "GET"
        headers = {}
        cookies = {}
        body = ""
        evidence = (str(issue.get("issueBackground", "")) + " " + str(issue.get("issueDetail", ""))).strip()

        if req_res_list:
            first_rr = req_res_list[0]
            raw_req = first_rr.get("request", "")
            
            if raw_req:
                try:
                    decoded_req = base64.b64decode(raw_req).decode("utf-8", errors="ignore")
                except Exception:
                    decoded_req = raw_req
                
                lines = decoded_req.splitlines()
                if lines:
                    req_line = lines[0].split(" ")
                    if len(req_line) >= 2:
                        method = req_line[0].upper()
                        path_in_req = req_line[1]
                        if path_in_req.startswith("/"):
                            url = f"{base_url}{path_in_req}"
                            
                    for idx, line in enumerate(lines[1:], start=1):
                        if not line.strip():
                            body = "\n".join(lines[idx+1:])
                            break
                        if ":" in line:
                            k, v = line.split(":", 1)
                            k = k.strip()
                            v = v.strip()
                            if k.lower() == "cookie":
                                cookie_parts = v.split(";")
                                for part in cookie_parts:
                                    if "=" in part:
                                        ck, cv = part.split("=", 1)
                                        cookies[ck.strip()] = cv.strip()
                            else:
                                headers[k] = v

        # Parameter extraction
        parameter = issue.get("parameter", "")
        location_text = issue.get("location", "")
        if not parameter and location_text:
            import re
            match = re.search(r"\[([^\]]+)\s+parameter\]", location_text, re.IGNORECASE)
            if match:
                parameter = match.group(1).strip()

        finding = {
            "scanner": "Burp Suite",
            "title": issue.get("name", "Unknown Issue"),
            "severity": issue.get("severity", "Medium"),
            "confidence": issue.get("confidence", "Certain"),
            "url": url,
            "method": method,
            "parameter": parameter,
            "headers": headers,
            "cookies": cookies,
            "body": body,
            "evidence": evidence,
            "raw_finding": issue
        }
        findings.append(finding)
        return findings

    def _parse_xml(self, xml_content: str) -> List[Dict[str, Any]]:
        findings = []
        try:
            content_stripped = xml_content.strip()
            first_bracket = content_stripped.find("<")
            if first_bracket > 0:
                content_stripped = content_stripped[first_bracket:]
            root = ET.fromstring(content_stripped)
        except Exception:
            return findings

        import re
        from urllib.parse import urlparse, parse_qs

        # Find all <issue> elements
        for issue in root.findall(".//issue"):
            title = issue.findtext("name", "Unknown Issue")
            severity = issue.findtext("severity", "Medium")
            confidence = issue.findtext("confidence", "Certain")
            
            protocol = issue.findtext("protocol", "http").strip()
            raw_host = issue.findtext("host", "localhost").strip()
            path = issue.findtext("path", "").strip()

            # Handle <host> values that already contain http:// or https://
            if raw_host.startswith("http://") or raw_host.startswith("https://"):
                base_url = raw_host.rstrip("/")
            else:
                base_url = f"{protocol}://{raw_host}".rstrip("/")
            
            url = f"{base_url}{path}" if path.startswith("/") else f"{base_url}/{path}"
            evidence = (issue.findtext("issueBackground", "") + " " + issue.findtext("issueDetail", "")).strip()

            method = "GET"
            headers = {}
            cookies = {}
            body = ""

            req_res = issue.find(".//requestresponse")
            if req_res is not None:
                req_el = req_res.find("request")
                if req_el is not None:
                    raw_req = (req_el.text or "").strip()
                    is_base64 = (
                        req_el.attrib.get("base64") == "true" or
                        req_el.attrib.get("encoding") == "base64" or
                        req_el.attrib.get("base64") == "1"
                    )

                    decoded_req = None
                    if raw_req:
                        if is_base64:
                            try:
                                decoded_req = base64.b64decode(raw_req).decode("utf-8", errors="ignore")
                            except Exception:
                                decoded_req = raw_req
                        else:
                            # Try base64 decoding if request looks like raw base64
                            try:
                                if not raw_req.startswith("GET") and not raw_req.startswith("POST") and not raw_req.startswith("PUT"):
                                    decoded_req = base64.b64decode(raw_req).decode("utf-8", errors="ignore")
                                else:
                                    decoded_req = raw_req
                            except Exception:
                                decoded_req = raw_req

                    if decoded_req:
                        lines = decoded_req.splitlines()
                        if lines:
                            req_line = lines[0].split(" ")
                            if len(req_line) >= 2:
                                method = req_line[0].upper()
                                path_in_req = req_line[1]
                                if path_in_req.startswith("/"):
                                    url = f"{base_url}{path_in_req}"
                            
                            for idx, line in enumerate(lines[1:], start=1):
                                if not line.strip():
                                    body = "\n".join(lines[idx+1:])
                                    break
                                if ":" in line:
                                    k, v = line.split(":", 1)
                                    k = k.strip()
                                    v = v.strip()
                                    if k.lower() == "cookie":
                                        cookie_parts = v.split(";")
                                        for part in cookie_parts:
                                            if "=" in part:
                                                ck, cv = part.split("=", 1)
                                                cookies[ck.strip()] = cv.strip()
                                    else:
                                        headers[k] = v

            # Parameter extraction: 1. <parameter> tag, 2. <location> tag regex, 3. URL query string, 4. body params
            parameter = issue.findtext("parameter", "").strip()
            location_text = issue.findtext("location", "").strip()

            if not parameter and location_text:
                match = re.search(r"\[([^\]]+)\s+parameter\]", location_text, re.IGNORECASE)
                if match:
                    parameter = match.group(1).strip()

            if not parameter and "?" in url:
                parsed_q = parse_qs(urlparse(url).query)
                if parsed_q:
                    parameter = list(parsed_q.keys())[0]

            if not parameter and body:
                body_str = body.strip()
                if body_str.startswith("{"):
                    try:
                        b_json = json.loads(body_str)
                        if isinstance(b_json, dict) and b_json:
                            parameter = list(b_json.keys())[0]
                    except Exception:
                        pass
                elif "=" in body_str:
                    try:
                        b_qs = parse_qs(body_str)
                        if b_qs:
                            parameter = list(b_qs.keys())[0]
                    except Exception:
                        pass

            finding = {
                "scanner": "Burp Suite",
                "title": title,
                "severity": severity,
                "confidence": confidence,
                "url": url,
                "method": method,
                "parameter": parameter,
                "headers": headers,
                "cookies": cookies,
                "body": body,
                "evidence": evidence,
                "raw_finding": {
                    "name": title,
                    "severity": severity,
                    "location": location_text
                }
            }
            findings.append(finding)
        return findings
