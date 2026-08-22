import json
import logging
from typing import Dict, Any
from app.config import settings
from app.reporting.evidence_report_generator import EvidenceReportGenerator

logger = logging.getLogger(__name__)

class ReportExplainer:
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
                logger.warning(f"Failed to initialize Gemini AI client: {e}")

        elif self.provider == "ollama":
            try:
                import ollama
                self.ollama_client = ollama.Client(host=settings.OLLAMA_HOST)
                self.ollama_model = settings.OLLAMA_MODEL
                self.client_available = True
            except Exception as e:
                logger.warning(f"Failed to initialize Ollama client: {e}")

    def explain_result(self, result_dict: Dict[str, Any], report_data: Dict[str, Any] = None) -> str:
        """
        Generates a natural language explanation based on deterministic report data.
        If AI is enabled, calls Gemini with strict prompt constraints (verdict cannot be changed).
        Otherwise, returns deterministic Markdown summary.
        """
        status = result_dict.get("status", "UNVERIFIABLE")
        vuln_type = result_dict.get("vulnerability_type", "Unknown")
        tool = result_dict.get("tool_used", "Unknown")
        evidence = result_dict.get("evidence", {})

        # Use provided report_data or build fallback
        if not report_data:
            summary = result_dict.get("reason") or f"{status} verdict determined by RuleEngine."
            conclusion = f"Verification finished with status {status}."
            recommendation = "Review security verification logs."
            strength = "HIGH" if status in ("TRUE_POSITIVE", "FALSE_POSITIVE") else "LOW"
            why_not = []
            indicators = []
            reason_codes = []
        else:
            summary = report_data.get("summary", "")
            conclusion = report_data.get("conclusion", "")
            recommendation = report_data.get("recommendation", "")
            strength = report_data.get("evidence_strength", "HIGH")
            why_not = report_data.get("why_not_true_positive", [])
            indicators = report_data.get("evidence_indicators", [])
            reason_codes = report_data.get("reason_codes", [])

        # Prompt tuned for a small local model (qwen2.5:2b-instruct -- see
        # module docstring / hackathon novelty #6). A 7-8B-class model can
        # hold a long multi-paragraph instruction block in working "attention"
        # and still follow every clause; a 2B model drops or blends clauses
        # under that much load. The fix here is NOT more instructions, it's
        # fewer and flatter ones, plus a single worked example so the model
        # pattern-matches the output shape instead of inferring it from
        # prose rules alone. Word budget is trimmed to 120 (was 200) because
        # 2B models tend to ramble/repeat past that length rather than stay
        # crisp, and a short worked example is worth more than an extra
        # paragraph of constraints for a model this size.
        few_shot = (
            "Example (for a TRUE_POSITIVE SQL_INJECTION with reason codes "
            "CONFIRMED_SQL_INJECTION_DETECTED):\n"
            "### Verification Result: TRUE_POSITIVE\n"
            "SQLMap confirmed a boolean-based blind SQL injection on the `id` "
            "parameter. The application returned different content for "
            "true/false conditions, proving the input reaches the database "
            "layer unsanitized. Remediate with parameterized queries.\n"
        )
        prompt = f"""You are a security analyst. Write a short markdown report for this result.

Rules:
- The verdict is {status}. Do not change or question it.
- Use only the facts listed below. Do not invent evidence.
- Max 120 words.

{few_shot}
Now write the same kind of report for this result:
Vulnerability Class: {vuln_type}
Verdict: {status}
Evidence Strength: {strength}
Tool: {tool}
Reason Codes: {', '.join(reason_codes) or 'none'}
Summary: {summary}
Evidence Indicators: {json.dumps(indicators)}
Why Not True Positive: {json.dumps(why_not)}
Conclusion: {conclusion}
Recommendation: {recommendation}
"""

        # Try to call Gemini if client is ready
        if self.client_available and self.provider == "gemini":
            try:
                response = self.model.generate_content(prompt)
                if response and response.text:
                    return response.text.strip()
            except Exception as e:
                logger.error(f"Gemini generation failed: {e}. Falling back to deterministic report.")

        # Try to call local Ollama model if ready. Small models occasionally
        # return an empty or near-empty completion (esp. under temperature=0
        # with a short max context); rather than silently shipping a blank
        # explanation, retry once before falling back to the deterministic
        # markdown generator -- reject/retry is the reliability lever that
        # matters most for a 2B model (spec-adjacent novelty #6).
        elif self.client_available and self.provider == "ollama":
            for attempt in range(2):
                try:
                    response = self.ollama_client.chat(
                        model=self.ollama_model,
                        messages=[
                            {
                                "role": "system",
                                "content": "You are a security analyst. Never change the given verdict. Output markdown only, no preamble, no extra commentary."
                            },
                            {"role": "user", "content": prompt},
                        ],
                        options={"temperature": 0},
                    )
                    text = response["message"]["content"].strip()
                    if len(text) < 20:
                        logger.warning(f"Ollama explanation too short (attempt {attempt + 1}/2, len={len(text)}); retrying.")
                        continue
                    # Safety check: verdict must not be contradicted in output
                    if status not in text and status.replace("_", " ") not in text:
                        logger.warning(f"Ollama explanation did not cite verdict '{status}'; flagging needs_review.")
                        text += f"\n\n> ⚠️ needs_review: explanation did not explicitly cite verdict `{status}`."
                    return text
                except Exception as e:
                    logger.error(f"Ollama generation failed (attempt {attempt + 1}/2): {e}.")
            logger.error("Ollama generation failed after retry; falling back to deterministic report.")

        # Local deterministic Markdown explanation fallback
        return self._generate_deterministic_explanation(
            status=status,
            vuln_type=vuln_type,
            tool=tool,
            strength=strength,
            summary=summary,
            indicators=indicators,
            why_not=why_not,
            conclusion=conclusion,
            recommendation=recommendation,
            reason_codes=reason_codes
        )

    def _generate_deterministic_explanation(
        self,
        status: str,
        vuln_type: str,
        tool: str,
        strength: str,
        summary: str,
        indicators: list,
        why_not: list,
        conclusion: str,
        recommendation: str,
        reason_codes: list
    ) -> str:
        lines = [
            f"### 🤖 Verification Analysis Report",
            f"",
            f"**VERDICT:** `{status}` | **VULNERABILITY CLASS:** `{vuln_type}` | **EVIDENCE STRENGTH:** `{strength}` | **TOOL:** `{tool}`",
            f"",
            f"**Summary:** {summary}",
            f""
        ]

        if indicators:
            lines.append("**Evidence Indicators:**")
            for ind in indicators:
                lines.append(f"- {ind}")
            lines.append("")

        if reason_codes:
            lines.append(f"**Reason Codes:** `{', '.join(reason_codes)}`")
            lines.append("")

        if status == "FALSE_POSITIVE" and why_not:
            lines.append("**Why this was not classified as TRUE_POSITIVE:**")
            for reason in why_not:
                lines.append(f"- {reason}")
            lines.append("")

        lines.append(f"**Conclusion:** {conclusion}")
        lines.append(f"**Recommendation:** {recommendation}")

        return "\n".join(lines)