"""
Payload mutation pre-verification step (spec §9.1 / §11 item 11): a single,
one-shot (no loop, no retry-and-replay) LLM call that generates context-aware
payload variants before handing off to sqlmap/dalfox, using response-header
fingerprinting (§9.4) scoped narrowly to feeding this step -- not standalone
recon.

Explicitly out of scope (per spec §9 "explicitly out of scope"): this module
never mutates -> re-runs -> re-mutates. It is called at most once per
verification, its output is handed to the adapter for a single execution,
and the RuleEngine verdict on that one execution is final. This is opt-in
(settings.ENABLE_PAYLOAD_MUTATION, default False) so it never changes
existing behavior/tests unless explicitly turned on -- it depends on Ollama
being reachable, which isn't guaranteed in every environment this repo runs
in (see PROJECT_SPEC.md's "code-only" constraint), and a failed/unavailable
LLM call here must never block verification: callers always get back an
empty list on any failure, meaning "run the adapter's normal default
payloads, unmutated."
"""
import json
import logging
import re
from typing import Any, Dict, List, Optional

from app.config import settings

logger = logging.getLogger(__name__)

# sqlmap --tamper is a documented, curated set of transformation scripts.
# The LLM is only ever allowed to pick names from this allowlist (never
# free-text) -- this keeps mutation auditable and stops a hallucinated
# tamper name from silently no-op'ing or crashing sqlmap.
SQLMAP_TAMPER_ALLOWLIST = (
    "space2comment", "space2plus", "space2randomblank", "between",
    "charencode", "charunicodeencode", "equaltolike", "greatest",
    "modsecurityversioned", "modsecurityzeroversioned", "randomcase",
    "apostrophemask", "apostrophenullencode", "unionalltounion",
)


class PayloadMutator:
    def __init__(self):
        self.provider = settings.AI_PROVIDER
        self.client_available = False

        if self.provider == "ollama":
            try:
                import ollama
                self.ollama_client = ollama.Client(host=settings.OLLAMA_HOST)
                self.ollama_model = settings.OLLAMA_MODEL
                self.client_available = True
            except Exception as e:
                logger.warning(f"Failed to initialize Ollama client in PayloadMutator: {e}")
        elif self.provider == "gemini" and settings.GEMINI_API_KEY:
            try:
                import google.generativeai as genai
                genai.configure(api_key=settings.GEMINI_API_KEY)
                self.model = genai.GenerativeModel("gemini-1.5-flash")
                self.client_available = True
            except Exception as e:
                logger.warning(f"Failed to initialize Gemini client in PayloadMutator: {e}")

    # ---------------------------------------------------------
    # §9.4 Target fingerprinting -- scoped only to feeding payload
    # generation below, not a standalone recon feature.
    # ---------------------------------------------------------

    @staticmethod
    def fingerprint_from_headers(headers: Dict[str, str]) -> Dict[str, Optional[str]]:
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        server = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")

        waf_hint = None
        for waf_name, marker in (
            ("cloudflare", "cloudflare"),
            ("akamai", "akamai"),
            ("modsecurity", "mod_security"),
            ("aws_waf", "awselb"),
        ):
            if marker in server.lower() or marker in powered_by.lower():
                waf_hint = waf_name
                break

        return {
            "server": server or None,
            "framework": powered_by or None,
            "waf_hint": waf_hint,
        }

    # ---------------------------------------------------------
    # One-shot mutation calls
    # ---------------------------------------------------------

    def mutate_sqli_tamper(
        self, fingerprint: Dict[str, Any], max_scripts: int = 3
    ) -> List[str]:
        """Returns 0-N sqlmap --tamper script names (from SQLMAP_TAMPER_ALLOWLIST
        only) suited to the fingerprinted target. Empty list on any failure --
        callers fall back to sqlmap's unmutated default behavior."""
        if not self.client_available:
            return []

        prompt = f"""
        You are selecting sqlmap --tamper scripts to improve SQLi detection
        against a fingerprinted web target, purely to increase catch rate for
        an already-authorized verification pass (no exploitation beyond what
        sqlmap already does).

        Target fingerprint: {json.dumps(fingerprint)}

        Choose at most {max_scripts} scripts from EXACTLY this allowed list
        (do not invent names outside it):
        {json.dumps(SQLMAP_TAMPER_ALLOWLIST)}

        Return ONLY a JSON array of chosen script name strings, e.g.
        ["space2comment", "randomcase"]. Return [] if none seem useful.
        """
        raw = self._call_llm_json(prompt)
        if not isinstance(raw, list):
            return []
        return [s for s in raw if s in SQLMAP_TAMPER_ALLOWLIST][:max_scripts]

    def mutate_xss_payloads(
        self, fingerprint: Dict[str, Any], base_parameter: str, max_payloads: int = 5
    ) -> List[str]:
        """Returns 0-N additional XSS payload strings for dalfox --custom-payload,
        DOM-context-appropriate and WAF-evasion-encoded per the fingerprint.
        Empty list on any failure -- callers fall back to dalfox's built-in
        payload set, unmutated."""
        if not self.client_available:
            return []

        prompt = f"""
        You are generating additional XSS payload variants for dalfox to try
        against an already-authorized verification target, to supplement
        (not replace) its built-in payload set.

        Target fingerprint: {json.dumps(fingerprint)}
        Parameter under test: {base_parameter}

        Generate at most {max_payloads} short, DOM-context-appropriate XSS
        payload strings (e.g. event-handler breakouts, encoded variants for
        the fingerprinted WAF if any). Each must be a single line with no
        newlines.

        Return ONLY a JSON array of payload strings.
        """
        raw = self._call_llm_json(prompt)
        if not isinstance(raw, list):
            return []
        return [str(p) for p in raw if isinstance(p, (str, int, float))][:max_payloads]

    # ---------------------------------------------------------
    # Shared LLM call plumbing (temperature 0, reject/retry on malformed
    # JSON -- same pattern as finding_analyzer.py / discrepancy_detector.py)
    # ---------------------------------------------------------

    def _call_llm_json(self, prompt: str):
        system_msg = "You output only valid JSON. No markdown, no commentary, no explanations."

        if self.provider == "ollama":
            for attempt in range(2):
                try:
                    response = self.ollama_client.chat(
                        model=self.ollama_model,
                        messages=[
                            {"role": "system", "content": system_msg},
                            {"role": "user", "content": prompt},
                        ],
                        format="json",
                        options={"temperature": 0},
                    )
                    return self._parse_json(response["message"]["content"])
                except json.JSONDecodeError as e:
                    logger.warning(f"PayloadMutator got malformed JSON (attempt {attempt + 1}/2): {e}")
                except Exception as e:
                    logger.error(f"PayloadMutator Ollama call failed: {e}")
                    return None
            return None

        elif self.provider == "gemini" and self.client_available:
            try:
                response = self.model.generate_content(prompt)
                if response and response.text:
                    return self._parse_json(response.text)
            except Exception as e:
                logger.error(f"PayloadMutator Gemini call failed: {e}")
            return None

        return None

    @staticmethod
    def _parse_json(text: str):
        cleaned = text.strip()
        if cleaned.startswith("```"):
            cleaned = re.sub(r"^```(?:json)?\n", "", cleaned)
            cleaned = re.sub(r"\n```$", "", cleaned)
        return json.loads(cleaned.strip())
