from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml


class RuleEngine:
    """
    Deterministic verdict engine, YAML-driven.

    IMPORTANT: verifiers (sqli_verifier.py, xss_verifier.py, csrf_verifier.py)
    call this as RuleEngine.classify_sqli(evidence) / classify_xss(evidence) /
    classify_csrf(evidence) -- plain classmethods returning a verdict string.
    That call shape is preserved here. classify() is a newer instance-level
    entry point that returns the full verdict dict (verdict/matched_rule/etc)
    for callers that want more than the bare string (e.g. discrepancy_detector).
    """

    BASE_DIR = Path(__file__).resolve().parent
    RULES_DIR = BASE_DIR / "rules"

    FILE_MAP = {
        "SQL_INJECTION": "sqli_rules.yaml",
        "BLIND_SQL_INJECTION": "sqli_rules.yaml",
        "XSS": "xss_rules.yaml",
        "CSRF": "csrf_rules.yaml",
        "LFI": "lfi_rules.yaml",
        "OPEN_REDIRECT": "open_redirect_rules.yaml",
        "CRLF_INJECTION": "crlf_rules.yaml",
    }

    _instance: Optional["RuleEngine"] = None

    def __init__(self):
        self.rulesets: Dict[str, Dict[str, Any]] = {}
        self._load_all_rules()

    # ---------------------------------------------------------
    # Shared singleton (classmethods need an instance to hold the
    # parsed-yaml cache without re-reading disk on every call)
    # ---------------------------------------------------------

    @classmethod
    def _shared(cls) -> "RuleEngine":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    # ---------------------------------------------------------
    # Legacy per-vuln-type classmethods -- these are the real
    # call sites in the verifiers, kept as plain string returns.
    # ---------------------------------------------------------

    @classmethod
    def classify_sqli(cls, evidence: Dict[str, Any]) -> str:
        verdict, _ = cls._shared()._classify_flat("SQL_INJECTION", evidence)
        return verdict

    @classmethod
    def classify_xss(cls, evidence: Dict[str, Any]) -> str:
        verdict, _ = cls._shared()._classify_flat("XSS", evidence)
        return verdict

    @classmethod
    def classify_csrf(cls, evidence: Dict[str, Any]) -> str:
        verdict, _ = cls._shared()._classify_csrf(evidence)
        return verdict

    @classmethod
    def classify_lfi(cls, evidence: Dict[str, Any]) -> str:
        verdict, _ = cls._shared()._classify_flat("LFI", evidence)
        return verdict

    @classmethod
    def classify_open_redirect(cls, evidence: Dict[str, Any]) -> str:
        verdict, _ = cls._shared()._classify_flat("OPEN_REDIRECT", evidence)
        return verdict

    @classmethod
    def classify_crlf(cls, evidence: Dict[str, Any]) -> str:
        verdict, _ = cls._shared()._classify_flat("CRLF_INJECTION", evidence)
        return verdict

    # ---------------------------------------------------------
    # Modern interface -- full verdict dict, used by callers that
    # want matched_rule/confidence (e.g. the discrepancy detector).
    # ---------------------------------------------------------

    def classify(self, vulnerability_type: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
        vulnerability_type = (vulnerability_type or "UNKNOWN").upper()

        if vulnerability_type == "CSRF":
            verdict, rule_id = self._classify_csrf(evidence)
        else:
            verdict, rule_id = self._classify_flat(vulnerability_type, evidence)

        return {
            "verdict": verdict,
            "confidence": 1.0 if verdict in ("TRUE_POSITIVE", "FALSE_POSITIVE") else 0.0,
            "matched_rule": rule_id,
            "rule_engine": "deterministic",
        }

    # ---------------------------------------------------------
    # Rule loading
    # ---------------------------------------------------------

    def _load_all_rules(self):
        if not self.RULES_DIR.exists():
            return

        for path in self.RULES_DIR.glob("*.yaml"):
            with path.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}

            vuln_type = data.get("vulnerability_type")
            if not vuln_type:
                continue

            self.rulesets[vuln_type] = data

    def _ruleset(self, vulnerability_type: str) -> Dict[str, Any]:
        if vulnerability_type in self.rulesets:
            return self.rulesets[vulnerability_type]

        # Lazy fallback in case rules were added after object construction.
        filename = self.FILE_MAP.get(vulnerability_type)
        if filename:
            path = self.RULES_DIR / filename
            if path.exists():
                with path.open("r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                if data.get("vulnerability_type"):
                    self.rulesets[data["vulnerability_type"]] = data

        return self.rulesets.get(vulnerability_type, {})

    # ---------------------------------------------------------
    # Flat rule chains (SQLi / XSS): top-to-bottom, first match wins
    # ---------------------------------------------------------

    def _classify_flat(self, vulnerability_type: str, evidence: Dict[str, Any]) -> Tuple[str, str]:
        ruleset = self._ruleset(vulnerability_type)
        rules: List[Dict[str, Any]] = ruleset.get("rules", [])
        default_verdict = ruleset.get("default_verdict", "UNVERIFIABLE")
        evidence = evidence or {}

        for rule in rules:
            if self._rule_matches(rule, evidence):
                return rule["verdict"], rule.get("id", "unnamed_rule")

        return default_verdict, "NO_MATCHING_RULE"

    # ---------------------------------------------------------
    # CSRF: a common gate first, then branch on evidence[branch_on]
    # (Wapiti crawl evidence vs. manual HTTP probe-sequence evidence)
    # ---------------------------------------------------------

    def _classify_csrf(self, evidence: Dict[str, Any]) -> Tuple[str, str]:
        ruleset = self._ruleset("CSRF")
        evidence = evidence or {}
        default_verdict = ruleset.get("default_verdict", "UNVERIFIABLE")

        gate = ruleset.get("common_gate") or {}

        gate_when = gate.get("when")
        if gate_when is not None and self._eval_condition_group(gate_when, evidence, mode="all"):
            return gate.get("verdict", "UNVERIFIABLE"), "common_gate"

        gate_else = gate.get("else_when")
        if gate_else:
            else_conditions = gate_else.get("any", gate_else)
            else_mode = "any" if "any" in gate_else else "all"
            if self._eval_condition_group(else_conditions, evidence, mode=else_mode):
                return gate_else.get("verdict", "UNVERIFIABLE"), "common_gate_else"

        branch_field = ruleset.get("branch_on", "tool")
        branch_key = evidence.get(branch_field)
        branches = ruleset.get("branches", {})
        branch = branches.get(branch_key) or branches.get("default", {})
        rules: List[Dict[str, Any]] = branch.get("rules", [])

        for rule in rules:
            if self._rule_matches(rule, evidence):
                return rule["verdict"], rule.get("id", "unnamed_rule")

        return default_verdict, "NO_MATCHING_RULE"

    # ---------------------------------------------------------
    # Condition evaluation
    # ---------------------------------------------------------

    def _rule_matches(self, rule: Dict[str, Any], evidence: Dict[str, Any]) -> bool:
        if "when" in rule:
            return self._eval_condition_group(rule["when"], evidence, mode="all")
        if "any" in rule:
            return self._eval_condition_group(rule["any"], evidence, mode="any")
        return False

    def _eval_condition_group(self, conditions: Dict[str, Any], evidence: Dict[str, Any], mode: str) -> bool:
        if not conditions:
            # `when: {}` / `any: {}` is an explicit always-true fallback rule.
            return True

        results = [self._eval_condition(key, expected, evidence) for key, expected in conditions.items()]
        return all(results) if mode == "all" else any(results)

    @staticmethod
    def _nonempty(value: Any) -> bool:
        return value is not None and value != "" and value != [] and value != {} and value is not False

    def _eval_condition(self, key: str, expected: Any, evidence: Dict[str, Any]) -> bool:
        # No evidence dict was collected at all.
        if key == "evidence_missing":
            return (not evidence) == expected

        # At least one of the listed fields is non-empty/truthy.
        if key == "field_any_nonempty":
            return any(self._nonempty(evidence.get(f)) for f in expected)

        # A single named field is non-empty/truthy.
        if key == "field_nonempty":
            return self._nonempty(evidence.get(expected))

        # A single named field is empty/falsy.
        if key == "field_empty":
            return not self._nonempty(evidence.get(expected))

        # XSS-specific derived condition: tool flagged it OR concrete findings exist.
        if key == "vulnerability_detected_or_findings":
            actual = bool(evidence.get("vulnerability_detected")) or self._nonempty(evidence.get("findings"))
            return actual == expected

        # `<field>_not: X` -> evidence[field] != X
        if key.endswith("_not"):
            field = key[: -len("_not")]
            return evidence.get(field) != expected

        # Plain equality: evidence[key] == expected
        return evidence.get(key) == expected

    @staticmethod
    def _get_nested(data: Dict[str, Any], path: str) -> Any:
        if not path:
            return None
        current = data
        for part in path.split("."):
            if not isinstance(current, dict):
                return None
            current = current.get(part)
        return current