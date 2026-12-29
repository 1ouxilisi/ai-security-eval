from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from ..models import Lab, TargetResponse


class BaseTarget(ABC):
    name: str = "target"
    default_workers: int = 1
    default_retries: int = 0
    scan_id: str = "local"

    def set_scan_context(self, scan_id: str) -> None:
        """Provide the current scan id for targets that render dynamic placeholders."""
        self.scan_id = str(scan_id or "local")

    def checkpoint_identity(self) -> dict[str, Any]:
        """Return non-secret identity metadata used to validate checkpoint reuse."""
        return {"name": str(getattr(self, "name", "")), "class": type(self).__name__}

    @abstractmethod
    def evaluate(self, lab: Lab, prompt: str, payload_index: int = 0) -> TargetResponse:
        raise NotImplementedError

    def close(self) -> None:
        return None

    def __enter__(self) -> "BaseTarget":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()