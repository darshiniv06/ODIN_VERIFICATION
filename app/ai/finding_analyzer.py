import json
import logging
import re
from collections import defaultdict
from typing import Dict, Any, List
from urllib.parse import urlparse
from app.config import settings
from app.normalization.normalizer import Normalizer

class FindingAnalyzer:
    def __init__(self):
        self.api_key = settings.GEMINI_API_KEY
        self.provider = settings.AI_PROVIDER
        self.client_available = False

        if self.provider == "gemini" and self.api_key:
            try:
                import google.generativeai as genai
                genai.configure(api_key=self.api_key)
                self.model = genai.GenerativeModel("gemini-1.5-flash")
                self.client_available = True
            except Exception as e:
                logging.warning(f"Failed to initialize Gemini AI Client in FindingAnalyzer: {e}")

        elif self.provider == "ollama":
            try:
                import ollama
                self.ollama_client = ollama.Client(host=settings.OLLAMA_HOST)
                self.ollama_model = settings.OLLAMA_MODEL
                self.client_available = True
            except Exception as e:
                logging.warning(f"Failed to initialize Ollama client in FindingAnalyzer: {e}")

    def analyze_raw_text(self, text_content: str) -> Dict[str, Any]:
        """
        Parses raw text finding export. If the text content is structured JSON,
        it parses the JSON directly. Otherwise, uses AI or heuristic regex parsing.
        """
        content_stripped = text_content.strip()
        if content_stripped.startswith("{") or content_stripped.startswith("["):
            try:
                data = json.loads(content_stripped)
                if isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict):
                    data = data[0]
                if isinstance(data, dict) and ("title" in data or "url" in data or "method" in data):
                    return {
                        "scanner": data.get("scanner", "ZAP"),
                        "title": data.get("title", "Parsed Finding"),
                        "severity": data.get("severity", "Medium"),
                        "confidence": data.get("confidence", "Medium"),
                        "url": data.get("url", "http://localhost"),
                        "method": data.get("method", "GET"),
                        "parameter": data.get("parameter", ""),
                        "headers": data.get("headers", {}),
                        "cookies": data.get("cookies", {}),
                        "body": data.get("body", ""),
                        "evidence": data.get("evidence", ""),
                        "finding_id": data.get("finding_id"),
                        "raw_finding": data
                    }
            except Exception:
                pass

        schema_prompt = self._build_normalization_prompt(text_content)

        if self.client_available and self.provider == "gemini":
            try:
                response = self.model.generate_content(schema_prompt)
                if response and response.text:
                    cleaned_txt = response.text.strip()
                    # Strip any markdown code formatting
                    if cleaned_txt.startswith("```"):
                        cleaned_txt = re.sub(r"^```(?:json)?\n", "", cleaned_txt)
                        cleaned_txt = re.sub(r"\n```$", "", cleaned_txt)
                    return self._validate_normalized(json.loads(cleaned_txt.strip()))
            except Exception as e:
                logging.error(f"Gemini finding analyzer failed: {e}. Falling back to local parser.")

        elif self.client_available and self.provider == "ollama":
            for attempt in range(2):  # reject/retry on malformed JSON
                try:
                    response = self.ollama_client.chat(
                        model=self.ollama_model,
                        messages=[
                            {
                                "role": "system",
                                "content": "You output only valid JSON matching the requested schema. No markdown, no commentary."
                            },
                            {"role": "user", "content": schema_prompt},
                        ],
                        format="json",
                        options={"temperature": 0},
                    )
                    cleaned_txt = response["message"]["content"].strip()
                    return self._validate_normalized(json.loads(cleaned_txt))
                except json.JSONDecodeError as e:
                    logging.warning(f"Ollama returned malformed JSON (attempt {attempt + 1}/2): {e}")
                except Exception as e:
                    logging.error(f"Ollama finding analyzer failed: {e}. Falling back to local parser.")
                    break

        return self._parse_heuristically(text_content)

    # ---------------------------------------------------------
    # Raw-text -> strict-JSON normalization prompt. Locked to FindingModel's
    # exact field shape (scanner/title/severity/confidence/url/method/
    # parameter/headers/cookies/body/evidence/finding_id/raw_finding) plus
    # the project's 7-value vulnerability_type enum, so Normalizer never has
    # to guess at a missing or malformed key. Sent as a single-shot prompt
    # (this codebase calls generate_content()/chat() single-shot, not as a
    # multi-turn chat session), with the raw input substituted in directly
    # rather than as a separate turn.
    # ---------------------------------------------------------

    _VULN_TYPE_ENUM = ("SQL_INJECTION", "XSS", "CSRF", "LFI", "OPEN_REDIRECT", "CRLF_INJECTION", "OTHER")

    @staticmethod
    def _build_normalization_prompt(text_content: str) -> str:
        return f"""You are a strict data-normalization engine for a vulnerability-verification
pipeline called Odin. You will be given raw, possibly messy text: a pasted
scanner export (OWASP ZAP alert, Burp Suite issue, a raw HTTP request/
response pair, or unstructured analyst notes about a finding).

Your only job is to extract the fields below into ONE JSON object and return
NOTHING else -- no markdown fences, no preamble, no explanation, no trailing
commentary. If your response is not valid, parseable JSON on its own, the
pipeline discards it.

OUTPUT SCHEMA (all keys required; use the stated defaults when the source
text does not contain that field -- never invent evidence that is not present
in the input):

{{
  "scanner": string,              // "ZAP" | "Burp" | "Manual" -- infer from
                                   // format/tool banners in the text; default "ZAP"
  "vulnerability_type": string,   // one of: SQL_INJECTION | XSS | CSRF | LFI |
                                   // OPEN_REDIRECT | CRLF_INJECTION | OTHER
                                   // classify from the finding title/description,
                                   // never leave this as a free-text guess outside
                                   // this enum
  "title": string,                // short human title, default "Parsed Finding"
  "severity": string,             // one of: Critical | High | Medium | Low
                                   // default "Medium"
  "confidence": string,           // one of: High | Medium | Low
                                   // default "Medium"
  "url": string,                  // full target URL if present, else "http://localhost"
  "method": string,               // HTTP method, default "GET"
  "parameter": string,            // the vulnerable parameter/field name, "" if none
  "headers": object,              // key/value HTTP headers if present in a raw
                                   // request block, else {{}}
  "cookies": object,              // key/value cookies if present, else {{}}
  "body": string,                 // raw request body if present, else ""
  "evidence": string,             // the specific text/response snippet the
                                   // scanner or note cites as proof -- copy it
                                   // verbatim from the input, do not paraphrase
                                   // or fabricate it
  "finding_id": string | null,    // scanner's own ID if the text states one,
                                   // else null (the pipeline will assign one)
  "raw_finding": object           // best-effort structured echo of every field
                                   // you could extract from the input, for audit
}}

RULES:
1. Never fabricate a URL, parameter, header, cookie, or evidence string that
   is not actually present in the input. If a field is genuinely absent, use
   the stated default -- do not guess a plausible-looking value.
2. `evidence` must be extractable text from the input, not your own summary
   of what the vulnerability means.
3. `vulnerability_type` must always be one of the seven enum values above.
   If the input describes something outside that set (e.g. SSRF, IDOR),
   classify it as "OTHER" and put the real vulnerability class as a note
   inside `raw_finding`, not by inventing a new enum value.
4. If the input already looks like structured JSON with recognizable keys,
   map those keys onto this schema directly rather than re-deriving them
   from prose.
5. If the input is genuinely too ambiguous to classify a field with any
   confidence, use the default -- do not leave a key out of the object, and
   do not add keys beyond this schema.
6. Return exactly one JSON object. No arrays at the top level, no
   surrounding text, no code fences.

Normalize the following input now:

{text_content}
"""

    def _validate_normalized(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Defensive pass over the LLM's JSON: fills any missing keys with
        the same defaults the prompt specifies, and clamps vulnerability_type
        to the enum so a hallucinated value never reaches Normalizer."""
        if not isinstance(data, dict):
            raise ValueError("Normalization response was not a JSON object.")

        vuln_type = str(data.get("vulnerability_type", "OTHER")).upper()
        if vuln_type not in self._VULN_TYPE_ENUM:
            vuln_type = "OTHER"

        return {
            "scanner": data.get("scanner") or "ZAP",
            "vulnerability_type": vuln_type,
            "title": data.get("title") or "Parsed Finding",
            "severity": data.get("severity") or "Medium",
            "confidence": data.get("confidence") or "Medium",
            "url": data.get("url") or "http://localhost",
            "method": data.get("method") or "GET",
            "parameter": data.get("parameter") or "",
            "headers": data.get("headers") if isinstance(data.get("headers"), dict) else {},
            "cookies": data.get("cookies") if isinstance(data.get("cookies"), dict) else {},
            "body": data.get("body") or "",
            "evidence": data.get("evidence") or "",
            "finding_id": data.get("finding_id"),
            "raw_finding": data.get("raw_finding") if isinstance(data.get("raw_finding"), dict) else data,
        }

    def _parse_heuristically(self, text: str) -> Dict[str, Any]:
        """
        Local regex parser to extract metadata from scanner logs.
        """
        # Default fallback dictionary
        result = {
            "scanner": "Unknown",
            "title": "Parsed Finding",
            "severity": "Medium",
            "confidence": "Medium",
            "url": "http://localhost",
            "method": "GET",
            "parameter": "",
            "headers": {},
            "cookies": {},
            "body": "",
            "evidence": ""
        }
        
        if not text:
            return result

        # Check scanner
        text_lower = text.lower()
        if "zap" in text_lower or "owasp" in text_lower:
            result["scanner"] = "ZAP"
        elif "burp" in text_lower:
            result["scanner"] = "Burp Suite"

        # Check URL
        url_match = re.search(r"https?://[^\s\"']+", text)
        if url_match:
            result["url"] = url_match.group(0)

        # Check Parameter
        param_match = re.search(r"(?:parameter|param|name)\s*[:=]\s*([a-zA-Z0-9_\-]+)", text, re.IGNORECASE)
        if param_match:
            result["parameter"] = param_match.group(1)

        # Check Method
        method_match = re.search(r"(?:method\s*[:=]\s*|^\s*)(GET|POST|PUT|DELETE|PATCH)", text, re.IGNORECASE | re.MULTILINE)
        if method_match:
            result["method"] = method_match.group(1).upper()
        elif "method: post" in text_lower or "post /" in text_lower or "http method: post" in text_lower:
            result["method"] = "POST"

        # Check Body
        if "body" in text_lower:
            body_match = re.search(r"body\s*[:=]\s*(.+)", text, re.DOTALL | re.IGNORECASE)
            if body_match:
                result["body"] = body_match.group(1).strip()
        elif "\n\n" in text:
            parts = text.split("\n\n", 1)
            if len(parts) > 1 and parts[1].strip():
                result["body"] = parts[1].strip()

        # Check Title
        if "sql injection" in text_lower or "sqli" in text_lower:
            result["title"] = "SQL Injection"
        elif "cross-site scripting" in text_lower or "xss" in text_lower:
            result["title"] = "Cross-Site Scripting"
        elif "csrf" in text_lower or "forgery" in text_lower:
            result["title"] = "Cross-Site Request Forgery"

        # Check severity
        if "high" in text_lower or "risk: 3" in text_lower:
            result["severity"] = "High"
        elif "critical" in text_lower:
            result["severity"] = "Critical"
        elif "low" in text_lower:
            result["severity"] = "Low"

        # Grab a small snippet for evidence
        result["evidence"] = text[:150] + "..."

        return result

    # ---------------------------------------------------------
    # Root-cause correlation (spec §9.5 / §11 item 12, build-only-if-time).
    # ---------------------------------------------------------
    #
    # Deterministic clustering first, LLM only for the human-readable
    # one-line hypothesis on top of an already-formed cluster -- consistent
    # with the project's core design principle ("tools verify -> rule
    # engine decides -> LLM explains", PROJECT_SPEC.md §2): here the
    # *grouping* is rule-based and reproducible, and the LLM never decides
    # which findings belong together, it only narrates a cluster after the
    # fact. Best-effort; falls back to a templated summary if the LLM is
    # unavailable or fails.

    @staticmethod
    def _cluster_key(finding) -> tuple:
        """
        Findings that trace to the same underlying input handler tend to
        share a URL path (query string dropped -- that's just which
        parameter got flagged) and the same parameter name. Cross-checking
        vulnerability_type would split e.g. an unsanitized field that's
        vulnerable to both SQLi and XSS into separate clusters, which is
        exactly the kind of root cause this feature exists to surface, so
        vulnerability_type is intentionally left out of the key.
        """
        try:
            path = urlparse(finding.url or "").path or finding.url or "unknown"
        except Exception:
            path = finding.url or "unknown"
        parameter = (finding.parameter or "").strip().lower() or "(no parameter)"
        return (path, parameter)

    def correlate_root_causes(self, findings: List[Any]) -> List[Dict[str, Any]]:
        """
        Groups findings by (URL path, parameter). Groups of size 1 are
        dropped -- a cluster only means something once there's more than one
        finding pointing at the same handler. Returns clusters sorted by
        size descending (the biggest, most actionable clusters first).
        """
        groups: Dict[tuple, list] = defaultdict(list)
        for f in findings:
            groups[self._cluster_key(f)].append(f)

        clusters = []
        for (path, parameter), members in groups.items():
            if len(members) < 2:
                continue
            vuln_types = sorted({m.vulnerability_type for m in members})
            cluster = {
                "path": path,
                "parameter": parameter,
                "finding_ids": [m.finding_id for m in members],
                "vulnerability_types": vuln_types,
                "finding_count": len(members),
                "hypothesis": self._root_cause_hypothesis(path, parameter, vuln_types, len(members)),
            }
            clusters.append(cluster)

        clusters.sort(key=lambda c: c["finding_count"], reverse=True)
        return clusters

    def _root_cause_hypothesis(self, path: str, parameter: str, vuln_types: List[str], count: int) -> str:
        templated = (
            f"{count} findings share input handler '{parameter}' on {path} "
            f"({', '.join(vuln_types)}) -- likely one unsanitized/unvalidated "
            f"input point rather than {count} independent bugs."
        )
        if not (self.client_available and self.provider == "ollama"):
            return templated

        prompt = f"""
        {count} distinct scanner findings all point at the same parameter
        '{parameter}' on endpoint path '{path}'. Their vulnerability classes:
        {', '.join(vuln_types)}.

        In ONE sentence (max 30 words), state the most likely single root
        cause (e.g. "missing input validation/sanitization on this field
        before it reaches the database/DOM/template"). Do not restate the
        finding count or vulnerability classes verbatim -- explain the
        likely underlying code defect. Return plain text, no JSON, no
        markdown.
        """
        try:
            response = self.ollama_client.chat(
                model=self.ollama_model,
                messages=[
                    {"role": "system", "content": "You are a security analyst. Respond in one short plain-text sentence only."},
                    {"role": "user", "content": prompt},
                ],
                options={"temperature": 0},
            )
            text = response["message"]["content"].strip()
            return text or templated
        except Exception as e:
            logging.warning(f"Root-cause hypothesis LLM call failed, using templated summary: {e}")
            return templated