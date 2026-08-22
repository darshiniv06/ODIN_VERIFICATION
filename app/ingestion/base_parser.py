from abc import ABC, abstractmethod
from typing import List, Dict, Any

class BaseParser(ABC):
    @abstractmethod
    def parse(self, raw_content: str) -> List[Dict[str, Any]]:
        """
        Parses raw scanner output file content and returns a list of dictionaries,
        each representing a raw finding from the scanner.
        """
        pass
