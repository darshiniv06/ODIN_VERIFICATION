from typing import Tuple
from app.models.verification_request import VerificationRequestModel
from app.config import settings

class ExecutionPolicy:
    SUPPORTED_VULN_TYPES = {"SQL_INJECTION", "XSS", "CSRF", "LFI", "OPEN_REDIRECT", "CRLF_INJECTION"}
    APPROVED_TOOLS = {"SQLMap", "Dalfox", "Wapiti", "Loxs", "Custom"}

    @classmethod
    def validate_execution(cls, request: VerificationRequestModel, tool: str) -> Tuple[bool, str]:
        """
        Validates the request parameters and tool selection against safety execution rules.
        Returns (is_allowed, reason).
        """
        # 1. Verify vulnerability type is supported
        if request.vulnerability_type not in cls.SUPPORTED_VULN_TYPES:
            return False, f"Vulnerability type '{request.vulnerability_type}' is not supported."

        # 2. Verify tool is approved
        if tool not in cls.APPROVED_TOOLS:
            return False, f"Tool '{tool}' is not in the approved tools list."

        # 3. Check configuration limits
        # E.g., make sure we don't have too many headers or complex request sizes
        if len(request.query_parameters or {}) > 20 or len(request.body_parameters or {}) > 20:
            return False, "Request exceeds maximum allowed parameter count."

        # 4. Mode constraints
        if settings.EXECUTION_MODE != "CONTROLLED_LAB":
            return False, f"Execution mode must be 'CONTROLLED_LAB', current: {settings.EXECUTION_MODE}"

        return True, "Execution policy validation passed."
