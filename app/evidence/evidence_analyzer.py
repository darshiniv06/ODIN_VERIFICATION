import re
from typing import Dict, Any, List

class EvidenceAnalyzer:
    SQL_ERROR_PATTERNS = [
        r"sql syntax",
        r"mysql_fetch",
        r"ora-\d+",
        r"postgresql error",
        r"sqlite3\.operationalerror",
        r"unclosed quotation mark",
        r"microsoft ole db provider for sql server",
        r"you have an error in your sql syntax",
        r"sqlstate"
    ]

    @classmethod
    def analyze_sqli_response(cls, response_body: str) -> Dict[str, Any]:
        """
        Parses a response body looking for database error signatures.
        """
        evidence = {
            "found_errors": False,
            "matched_signatures": [],
            "evidence_strength": "LOW"
        }
        
        if not response_body:
            return evidence

        body_lower = response_body.lower()
        for pattern in cls.SQL_ERROR_PATTERNS:
            if re.search(pattern, body_lower):
                evidence["found_errors"] = True
                evidence["matched_signatures"].append(pattern)

        if evidence["found_errors"]:
            evidence["evidence_strength"] = "HIGH"
            evidence["description"] = f"Detected database error signature(s): {', '.join(evidence['matched_signatures'])}"
        else:
            evidence["description"] = "No SQL database error signatures detected in the response."

        return evidence

    @classmethod
    def analyze_xss_reflection(cls, response_body: str, injected_payload: str) -> Dict[str, Any]:
        """
        Checks if the injected payload is reflected in the response body.
        If it contains tags, checks if they are reflected unescaped.
        """
        evidence = {
            "reflected": False,
            "unescaped": False,
            "reflection_count": 0,
            "evidence_strength": "LOW",
            "description": "Payload was not reflected in the response."
        }

        if not response_body or not injected_payload:
            return evidence

        # Count occurrences
        count = response_body.count(injected_payload)
        if count > 0:
            evidence["reflected"] = True
            evidence["reflection_count"] = count
            evidence["unescaped"] = True
            evidence["evidence_strength"] = "HIGH"
            evidence["description"] = f"Payload was reflected unescaped {count} time(s) in the HTML response."
            return evidence

        # Check if reflected in escaped form (e.g. &lt; and &gt; instead of < and >)
        # Try to replace tags with HTML entities and search
        escaped_payload = (
            injected_payload.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )
        escaped_count = response_body.count(escaped_payload)
        if escaped_count > 0:
            evidence["reflected"] = True
            evidence["unescaped"] = False
            evidence["reflection_count"] = escaped_count
            evidence["evidence_strength"] = "MEDIUM"
            evidence["description"] = f"Payload was reflected, but properly HTML-escaped ({escaped_count} times). Vulnerability is mitigated."

        return evidence
