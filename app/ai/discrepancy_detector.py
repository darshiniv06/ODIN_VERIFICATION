import json
import logging
import re
from typing import Any, Dict, List, Optional

from app.config import settings
from app.classification.rule_engine import RuleEngine

logger = logging.getLogger(__name__)


class DiscrepancyDetector:
    """
    Independent second opinion on a RuleEngine verdict.

    This is deliberately NOT report_explainer.py: report_explainer takes the
    RuleEngine's verdict as already-decided and is constrained to explain it
    without contradiction. DiscrepancyDetector does the opposite -- it shows
    the LLM the *evidence only* (never the deterministic verdict), asks the
    LLM to reach its own conclusion, and then diffs that conclusion against
    RuleEngine.classify() to surface cases worth a human's attention:
    rule gaps, mis-tagged evidence fields, or a verdict that "looks right"
    mechanically but reads wrong to an analyst.

    The deterministic RuleEngine verdict remains authoritative for status.
    This module never overwrites result_model.status -- it only annotates.
    """

    ALLOWED_VERDICTS = ("TRUE_POSITIVE", "FALSE_POSITIVE", "UNVERIFIABLE")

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
                logger.warning(f"Failed to initialize Gemini AI client in DiscrepancyDetector: {e}")

        elif self.provider == "ollama":
            try:
                import ollama
                self.ollama_client = ollama.Client(host=settings.OLLAMA_HOST)
                self.ollama_model = settings.OLLAMA_MODEL
                self.client_available = True
            except Exception as e:
                logger.warning(f"Failed to initialize Ollama client in DiscrepancyDetector: {e}")

    def check(
        self,
        vulnerability_type: str,
        evidence: Dict[str, Any],
        rule_engine_verdict: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Runs the independent LLM review and compares it to the deterministic
        verdict. If `rule_engine_verdict` isn't supplied, it's computed here
        via RuleEngine.classify() so this can be called standalone.

        Returns a dict:
            {
                "rule_engine_verdict": "TRUE_POSITIVE" | "FALSE_POSITIVE" | "UNVERIFIABLE",
                "llm_verdict": same enum, or None if the LLM was unavailable,
                "agrees": bool | None,
                "llm_reasoning": str,
                "llm_confidence": "High" | "Medium" | "Low" | None,
                "flagged_for_review": bool,
                "provider": "gemini" | "ollama" | "none",
            }
        """
        evidence = evidence or {}

        if rule_engine_verdict is None:
            rule_engine_verdict = RuleEngine().classify(vulnerability_type, evidence)

        deterministic_status = rule_engine_verdict.get("verdict", "UNVERIFIABLE")

        llm_result = self._get_independent_llm_verdict(vulnerability_type, evidence)

        if llm_result is None:
            return {
                "rule_engine_verdict": deterministic_status,
                "llm_verdict": None,
                "agrees": None,
                "llm_reasoning": "LLM unavailable; no independent review performed.",
                "llm_confidence": None,
                "flagged_for_review": False,
                "provider": "none",
            }

        llm_status = llm_result.get("verdict")
        agrees = llm_status == deterministic_status

        return {
            "rule_engine_verdict": deterministic_status,
            "llm_verdict": llm_status,
            "agrees": agrees,
            "llm_reasoning": llm_result.get("reasoning", ""),
            "llm_confidence": llm_result.get("confidence"),
            "flagged_for_review": not agrees,
            "provider": self.provider if self.client_available else "none",
        }

    # ---------------------------------------------------------
    # Independent LLM pass -- deliberately given evidence only,
    # never the RuleEngine's verdict or matched rule id.
    # ---------------------------------------------------------

    # Two short worked examples for the local small model (qwen2.5:2b-instruct,
    # see app/hubs/_loxs_impl.py module docstring / hackathon novelty #6).
    # A 2B model is far more reliable at reproducing a JSON *shape* it has
    # just seen than at inferring one purely from a schema description --
    # so pattern examples do more for output validity here than more prose
    # constraints would.
    _FEW_SHOT_EXAMPLES = (
        'Evidence: {"vulnerability_detected": true, "injections": [{"technique": "boolean-based blind"}]}\n'
        'Output: {"verdict": "TRUE_POSITIVE", "confidence": "High", "reasoning": "Injections list is non-empty with a confirmed technique, indicating the payload altered query logic."}\n'
        '\n'
        'Evidence: {"vulnerability_detected": false, "target_reachable": true, "verification_completed": true}\n'
        'Output: {"verdict": "FALSE_POSITIVE", "confidence": "Medium", "reasoning": "Verification completed against a reachable target with no vulnerability_detected flag set, so no exploit was reproduced."}\n'
    )

    def _build_prompt(self, vulnerability_type: str, evidence: Dict[str, Any]) -> str:
        return f"""You are an independent analyst. Read only the evidence below (you were not told what any rules engine decided) and give your own verdict.

Vulnerability Class: {vulnerability_type}

Two worked examples:
{self._FEW_SHOT_EXAMPLES}
Now do the same for this evidence:
{json.dumps(evidence, default=str)}

Reply with ONLY this JSON shape, nothing else:
{{"verdict": "TRUE_POSITIVE" or "FALSE_POSITIVE" or "UNVERIFIABLE", "confidence": "High" or "Medium" or "Low", "reasoning": "1-2 sentences citing specific evidence fields"}}
"""

    def _get_independent_llm_verdict(
        self, vulnerability_type: str, evidence: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        if not self.client_available:
            return None

        prompt = self._build_prompt(vulnerability_type, evidence)

        if self.provider == "gemini":
            try:
                response = self.model.generate_content(prompt)
                if response and response.text:
                    return self._parse_llm_json(response.text)
            except Exception as e:
                logger.error(f"Gemini discrepancy check failed: {e}")
                return None

        elif self.provider == "ollama":
            for attempt in range(2):  # reject/retry on malformed JSON, matches finding_analyzer.py
                try:
                    response = self.ollama_client.chat(
                        model=self.ollama_model,
                        messages=[
                            {
                                "role": "system",
                                "content": (
                                    "You are an independent second-opinion security analyst. "
                                    "You output only valid JSON matching the requested schema. "
                                    "No markdown, no commentary."
                                ),
                            },
                            {"role": "user", "content": prompt},
                        ],
                        format="json",
                        options={"temperature": 0},
                    )
                    cleaned_txt = response["message"]["content"].strip()
                    return self._parse_llm_json(cleaned_txt)
                except json.JSONDecodeError as e:
                    logger.warning(f"Ollama discrepancy check returned malformed JSON (attempt {attempt + 1}/2): {e}")
                except Exception as e:
                    logger.error(f"Ollama discrepancy check failed: {e}")
                    return None

        return None

    def _parse_llm_json(self, text: str) -> Optional[Dict[str, Any]]:
        cleaned = text.strip()
        if cleaned.startswith("```"):
            cleaned = re.sub(r"^```(?:json)?\n", "", cleaned)
            cleaned = re.sub(r"\n```$", "", cleaned)

        try:
            data = json.loads(cleaned.strip())
        except json.JSONDecodeError as e:
            logger.warning(f"DiscrepancyDetector could not parse LLM JSON: {e}")
            return None

        verdict = str(data.get("verdict", "")).upper()
        if verdict not in self.ALLOWED_VERDICTS:
            logger.warning(f"DiscrepancyDetector got unrecognized verdict '{verdict}' from LLM; discarding.")
            return None

        data["verdict"] = verdict
        return data

    # ---------------------------------------------------------
    # Batch helper -- used by scripts/precision_recall.py to flag
    # disagreements across a labeled dataset without re-instantiating
    # a client per finding.
    # ---------------------------------------------------------

    def check_batch(
        self, items: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        items: list of {"vulnerability_type": str, "evidence": dict, "rule_engine_verdict": dict (optional)}
        Returns the same list length, one discrepancy-check result per item.
        """
        results = []
        for item in items:
            results.append(
                self.check(
                    vulnerability_type=item.get("vulnerability_type", "UNKNOWN"),
                    evidence=item.get("evidence", {}),
                    rule_engine_verdict=item.get("rule_engine_verdict"),
                )
            )
        return results
