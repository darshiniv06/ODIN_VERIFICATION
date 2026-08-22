from abc import ABC, abstractmethod
from typing import Dict, Any
from app.models.verification_request import VerificationRequestModel

class BaseAdapter(ABC):
    @abstractmethod
    def health_check(self) -> bool:
        """
        Checks if the external security tool is available (installed/running).
        Returns True if healthy, False otherwise.
        """
        pass

    @abstractmethod
    def execute(self, request: VerificationRequestModel) -> Dict[str, Any]:
        """
        Executes the tool with the given VerificationRequest.
        Returns a dictionary containing:
        {
            "status": str (TRUE_POSITIVE, FALSE_POSITIVE, UNVERIFIABLE),
            "evidence": dict,
            "raw_result": any,
            "error": str or None,
            "execution_time": float
        }
        """
        pass
