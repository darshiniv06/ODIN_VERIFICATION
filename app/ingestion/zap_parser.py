import json
import xml.etree.ElementTree as ET
from typing import List, Dict, Any
from app.ingestion.base_parser import BaseParser

class ZapParser(BaseParser):
    def parse(self, raw_content: str) -> List[Dict[str, Any]]:
        findings = []
        
        # Detect if XML format
        content_stripped = raw_content.strip()
        if content_stripped.startswith("<") or "<?xml" in raw_content:
            return self._parse_xml(raw_content)

        try:
            data = json.loads(raw_content)
        except json.JSONDecodeError:
            return findings

        # Support direct flat finding dict, list format, or standard ZAP JSON structure
        sites = []
        if isinstance(data, dict):
            if "site" in data and data["site"]:
                # NOTE: ZAP's Automation Framework can emit a JSON document
                # that has this same top-level shape (@programName, site,
                # afEnv, afPlanErrors, domains, logFile, diagnostics...) for
                # plan *progress/log* output, not just for an actual alerts
                # report. When no alerts were raised (or the wrong export
                # was saved), "site" comes back as JSON null rather than
                # being absent -- `"site" in data` is still True, so without
                # this truthiness check we'd wrap None into [None] below and
                # crash with AttributeError on site.get(...). Falling
                # through to the empty `sites = []` list here instead means
                # a genuinely empty/malformed ZAP export produces a clean
                # "No findings could be parsed" 400 instead of a 500.
                sites = data["site"]
                if not isinstance(sites, list):
                    sites = [sites]
            elif "alerts" in data:
                alerts = data["alerts"]
                for alert in alerts:
                    findings.extend(self._parse_alert(alert, data.get("site", "unknown")))
                return findings
            elif "alert" in data:
                findings.extend(self._parse_alert(data, "unknown"))
                return findings
            elif "title" in data or "url" in data:
                # Direct flat finding JSON object
                return [{
                    "scanner": data.get("scanner", "ZAP"),
                    "title": data.get("title", "Unknown Alert"),
                    "severity": data.get("severity", "Medium"),
                    "confidence": data.get("confidence", "Medium"),
                    "url": data.get("url", ""),
                    "method": data.get("method", "GET"),
                    "parameter": data.get("parameter", ""),
                    "headers": data.get("headers", {}),
                    "cookies": data.get("cookies", {}),
                    "body": data.get("body", ""),
                    "evidence": data.get("evidence", ""),
                    "finding_id": data.get("finding_id"),
                    "raw_finding": data
                }]
        elif isinstance(data, list):
            if len(data) > 0 and isinstance(data[0], dict) and ("title" in data[0] or "url" in data[0]):
                flat_findings = []
                for item in data:
                    flat_findings.append({
                        "scanner": item.get("scanner", "ZAP"),
                        "title": item.get("title", "Unknown Alert"),
                        "severity": item.get("severity", "Medium"),
                        "confidence": item.get("confidence", "Medium"),
                        "url": item.get("url", ""),
                        "method": item.get("method", "GET"),
                        "parameter": item.get("parameter", ""),
                        "headers": item.get("headers", {}),
                        "cookies": item.get("cookies", {}),
                        "body": item.get("body", ""),
                        "evidence": item.get("evidence", ""),
                        "finding_id": item.get("finding_id"),
                        "raw_finding": item
                    })
                return flat_findings

        for site in sites:
            if not isinstance(site, dict):
                continue
            site_name = site.get("@name", "unknown")
            alerts = site.get("alerts", [])
            if not isinstance(alerts, list):
                alerts = [alerts]
            for alert in alerts:
                findings.extend(self._parse_alert(alert, site_name))

        return findings

    def _parse_alert(self, alert: Dict[str, Any], site_name: str) -> List[Dict[str, Any]]:
        instances = alert.get("instances", [])
        if not isinstance(instances, list):
            instances = [instances]

        alert_findings = []
        for index, inst in enumerate(instances):
            # ZAP's "Traditional JSON Report" (no request/response detail)
            # uses "header"/"body" on each instance -- but the richer
            # "Traditional JSON Report - with Requests and Responses"
            # template (needed to get real session cookies through, see
            # xss_verifier.py's session-context check) uses different,
            # hyphenated field names instead: "request-header" and
            # "request-body". Both were real ZAP exports seen this session;
            # falling back covers either template without needing the user
            # to pick a specific one. ("response-header"/"response-body"
            # also exist on the richer export but aren't consumed here --
            # only the outgoing request matters for replay.)
            raw_req_header = inst.get("header") or inst.get("request-header", "")
            method = inst.get("method", "GET")
            url = inst.get("uri", site_name)
            param = inst.get("param", "")
            evidence = inst.get("evidence", "")
            attack = inst.get("attack", "")
            body = inst.get("body") or inst.get("request-body", "")

            headers = {}
            cookies = {}
            if raw_req_header:
                lines = raw_req_header.splitlines()
                for line in lines[1:]:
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

            finding = {
                "scanner": "ZAP",
                "title": alert.get("alert", alert.get("name", "Unknown Alert")),
                "severity": alert.get("riskdesc", alert.get("riskcode", "Medium")).split(" ")[0],
                "confidence": alert.get("confidence", "Medium"),
                "url": url,
                "method": method,
                "parameter": param,
                "headers": headers,
                "cookies": cookies,
                "body": body,
                "evidence": evidence or alert.get("desc", ""),
                "finding_id": inst.get("finding_id") or alert.get("finding_id"),
                "raw_finding": {
                    "alert": alert,
                    "instance": inst
                }
            }
            alert_findings.append(finding)
            
        return alert_findings

    def _parse_xml(self, xml_content: str) -> List[Dict[str, Any]]:
        findings = []
        try:
            root = ET.fromstring(xml_content)
        except Exception:
            return findings

        # Find all <site> nodes
        for site in root.findall(".//site"):
            site_name = site.attrib.get("name", "unknown")
            # Get alerts
            for alert in site.findall(".//alertitem"):
                title = alert.findtext("alert", "Unknown Alert")
                severity_desc = alert.findtext("riskdesc", "Medium")
                severity = severity_desc.split(" ")[0] if severity_desc else "Medium"
                confidence = alert.findtext("confidence", "Medium")
                desc = alert.findtext("desc", "")
                pluginid = alert.findtext("pluginid")
                cweid = alert.findtext("cweid")
                wascid = alert.findtext("wascid")
                
                # Retrieve individual trigger instances
                for inst in alert.findall(".//instance"):
                    url = inst.findtext("uri", site_name)
                    method = inst.findtext("method", "GET")
                    param = inst.findtext("param", "")
                    evidence = inst.findtext("evidence", "")
                    raw_req_header = inst.findtext("header", "")
                    body = inst.findtext("body", "")
                    attack = inst.findtext("attack", "")

                    headers = {}
                    cookies = {}
                    if raw_req_header:
                        lines = raw_req_header.splitlines()
                        for line in lines[1:]:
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

                    finding = {
                        "scanner": "ZAP",
                        "title": title,
                        "severity": severity,
                        "confidence": confidence,
                        "url": url,
                        "method": method,
                        "parameter": param,
                        "headers": headers,
                        "cookies": cookies,
                        "body": body,
                        "evidence": evidence or desc,
                        "finding_id": inst.attrib.get("finding_id") or alert.attrib.get("finding_id") or inst.findtext("finding_id") or alert.findtext("finding_id"),
                        "raw_finding": {
                            "alert": {
                                "alert": title,
                                "name": title,
                                "pluginid": pluginid,
                                "riskdesc": severity_desc,
                                "confidence": confidence,
                                "cweid": cweid,
                                "wascid": wascid,
                                "desc": desc
                            },
                            "instance": {
                                "uri": url,
                                "method": method,
                                "param": param,
                                "attack": attack,
                                "evidence": evidence,
                                "header": raw_req_header,
                                "body": body
                            }
                        }
                    }
                    findings.append(finding)
        return findings
