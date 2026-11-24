"""ReconForge v5.0 - Abstract Base Assessment Module."""

from abc import ABC, abstractmethod
import time
from typing import Any, Dict, List, Optional
from core.execution_manager import ExecutionManager
from core.logger import get_logger
from modules.models import PipelineStageResult
from scope.enforcement import ScopeEnforcer


class BaseModule(ABC):
    """Abstract base class for all ReconForge assessment modules."""

    def __init__(
        self,
        name: str,
        category: str,
        description: str = "",
        scope_enforcer: Optional[ScopeEnforcer] = None,
        exec_manager: Optional[ExecutionManager] = None,
        config: Optional[Dict[str, Any]] = None
    ):
        self.name = name
        self.category = category
        self.description = description
        self.scope_enforcer = scope_enforcer
        self.exec_manager = exec_manager or ExecutionManager()
        self.config = config or {}
        self.logger = get_logger()

    @abstractmethod
    def is_available(self) -> bool:
        """Checks if required binaries or dependencies are installed."""
        pass

    @abstractmethod
    def execute(self, targets: List[str], **kwargs) -> PipelineStageResult:
        """Executes the module against in-scope targets and returns normalized results."""
        pass

    def run_scoped(self, targets: List[str], **kwargs) -> PipelineStageResult:
        """Filters targets against scope before triggering execution."""
        start_time = time.time()

        if not self.is_available():
            duration = time.time() - start_time
            self.logger.warning(f"Module '{self.name}' skipped: required binary not found.")
            return PipelineStageResult(
                stage_name=self.name,
                success=False,
                data=[],
                item_count=0,
                duration_seconds=duration,
                error=f"Tool required for '{self.name}' is not installed or available."
            )

        # Apply scope filtering if an enforcer is attached
        approved_targets = targets
        warnings = []
        if self.scope_enforcer:
            approved_targets, rejected = self.scope_enforcer.filter_targets(targets)
            if rejected:
                self.logger.info(
                    f"ScopeEnforcer filtered out {len(rejected)} out-of-scope targets before '{self.name}'."
                )
                for r in rejected[:3]:
                    warnings.append(f"Blocked {r.target}: {r.reason}")

        if not approved_targets:
            duration = time.time() - start_time
            return PipelineStageResult(
                stage_name=self.name,
                success=True,
                data=[],
                item_count=0,
                duration_seconds=duration,
                warnings=warnings + ["No authorized in-scope targets to scan."]
            )

        try:
            result = self.execute(approved_targets, **kwargs)
            result.duration_seconds = time.time() - start_time
            result.warnings.extend(warnings)
            return result
        except Exception as e:
            duration = time.time() - start_time
            self.logger.error(f"Module '{self.name}' encountered error: {e}")
            return PipelineStageResult(
                stage_name=self.name,
                success=False,
                data=[],
                item_count=0,
                duration_seconds=duration,
                error=str(e),
                warnings=warnings
            )
