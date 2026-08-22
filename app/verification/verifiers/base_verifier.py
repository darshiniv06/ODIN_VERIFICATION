import os
import json
from abc import ABC, abstractmethod
from typing import List, Dict, Any
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel

class BaseVerifier(ABC):
    def __init__(self, vulnerability_type: str, cases_filename: str):
        self.vulnerability_type = vulnerability_type
        self.cases = self._load_cases(cases_filename)

    def _load_cases(self, filename: str) -> List[Dict[str, Any]]:
        """
        Loads the vulnerability verification cases from JSON files.
        """
        try:
            cases_path = os.path.join(
                os.path.dirname(os.path.dirname(__file__)),
                "cases",
                filename
            )
            if os.path.exists(cases_path):
                with open(cases_path, "r") as f:
                    return json.load(f)
        except Exception as e:
            print(f"Error loading verification cases from {filename}: {e}")
        return []

    def validate_parameter_binding(self, request: VerificationRequestModel, db: Any = None) -> tuple:
        """
        Validates parameter presence and matching between original finding and verification request.
        Returns: (is_valid, original_parameter, tested_parameter, reason)
        """
        meta = request.verification_metadata if isinstance(request.verification_metadata, dict) else {}
        req_param = meta.get("parameter")

        orig_param = meta.get("original_parameter")
        if not orig_param and db:
            try:
                from app.models.finding import FindingModel
                finding_obj = db.query(FindingModel).filter(FindingModel.finding_id == request.finding_id).first()
                if finding_obj and finding_obj.parameter:
                    orig_param = finding_obj.parameter
            except Exception:
                pass

        if orig_param is None and "parameter" in meta:
            orig_param = meta.get("parameter")

        orig_clean = orig_param.strip() if isinstance(orig_param, str) and orig_param.strip() else None
        req_clean = req_param.strip() if isinstance(req_param, str) and req_param.strip() else None

        if orig_clean:
            if not req_clean:
                reason = f"Original finding parameter '{orig_clean}' could not be bound to the verification request (parameter is missing or empty)."
                return False, orig_clean, req_clean, reason
            elif req_clean.lower() != orig_clean.lower():
                reason = f"Verification request parameter '{req_clean}' does not match original finding parameter '{orig_clean}'."
                return False, orig_clean, req_clean, reason

        return True, orig_clean, req_clean, "Parameter binding valid."

    @abstractmethod
    def verify(self, request: VerificationRequestModel, db: Any) -> VerificationResultModel:
        """
        Runs the vulnerability-specific verification checks.
        """
        pass
