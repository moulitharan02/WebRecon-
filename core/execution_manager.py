"""ReconForge v5.0 - Subprocess & Execution Manager.

Provides robust, timeout-controlled, rate-limited execution of external security tools.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import os
import shutil
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional
from .logger import get_logger


@dataclass
class CommandResult:
    """Normalized output from external tool execution."""
    command: List[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    error_message: Optional[str] = None

    @property
    def is_success(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


class ExecutionManager:
    """Manages command execution, concurrency, timeouts, and process lifecycle."""

    def __init__(self, max_workers: int = 10, default_timeout: int = 300):
        self.max_workers = max_workers
        self.default_timeout = default_timeout
        self.logger = get_logger()

    @staticmethod
    def is_tool_installed(binary_name: str) -> bool:
        """Checks if a binary is accessible in the system PATH or standard Go paths."""
        if shutil.which(binary_name):
            return True

        # Check standard Go installation directories
        extra_paths = [
            os.path.expanduser("~/go/bin"),
            "/root/go/bin",
            "/usr/local/go/bin",
            "/usr/local/bin"
        ]
        for p in extra_paths:
            candidate = os.path.join(p, binary_name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return True
        return False

    @staticmethod
    def resolve_binary(binary_name: str) -> str:
        """Finds the absolute path to a tool binary."""
        found = shutil.which(binary_name)
        if found:
            return found

        extra_paths = [
            os.path.expanduser("~/go/bin"),
            "/root/go/bin",
            "/usr/local/go/bin",
            "/usr/local/bin"
        ]
        for p in extra_paths:
            candidate = os.path.join(p, binary_name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        return binary_name

    def run_command(
        self,
        command: List[str],
        timeout: Optional[int] = None,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        input_data: Optional[str] = None
    ) -> CommandResult:
        """Executes a command synchronously with strict timeout controls."""
        effective_timeout = timeout or self.default_timeout
        start_time = time.time()

        # Augment PATH with Go directories
        exec_env = os.environ.copy()
        if env:
            exec_env.update(env)

        go_paths = [
            os.path.expanduser("~/go/bin"),
            "/root/go/bin",
            "/usr/local/go/bin",
        ]
        current_path = exec_env.get("PATH", "")
        for gp in go_paths:
            if gp not in current_path:
                current_path = f"{gp}:{current_path}"
        exec_env["PATH"] = current_path

        resolved_cmd = list(command)
        if resolved_cmd:
            resolved_cmd[0] = self.resolve_binary(resolved_cmd[0])

        # Redact secrets for log hygiene
        safe_log_cmd = []
        for arg in resolved_cmd:
            if any(k in arg.lower() for k in ["token", "secret", "password", "key=", "webhook"]):
                safe_log_cmd.append("[REDACTED_SECRET]")
            else:
                safe_log_cmd.append(arg)

        self.logger.debug(f"Executing: {' '.join(safe_log_cmd)} (timeout: {effective_timeout}s)")

        try:
            process = subprocess.Popen(
                resolved_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE if input_data else None,
                cwd=cwd,
                env=exec_env,
                text=True
            )

            stdout, stderr = process.communicate(input=input_data, timeout=effective_timeout)
            duration = time.time() - start_time
            return CommandResult(
                command=resolved_cmd,
                exit_code=process.returncode,
                stdout=stdout,
                stderr=stderr,
                duration_seconds=duration,
                timed_out=False
            )

        except subprocess.TimeoutExpired:
            duration = time.time() - start_time
            process.kill()
            stdout, stderr = process.communicate()
            self.logger.warning(f"Command timed out after {effective_timeout}s: {' '.join(resolved_cmd)}")
            return CommandResult(
                command=resolved_cmd,
                exit_code=-1,
                stdout=stdout or "",
                stderr=stderr or "",
                duration_seconds=duration,
                timed_out=True,
                error_message=f"Command timed out after {effective_timeout} seconds"
            )

        except Exception as e:
            duration = time.time() - start_time
            self.logger.error(f"Failed to execute {' '.join(resolved_cmd)}: {e}")
            return CommandResult(
                command=resolved_cmd,
                exit_code=-1,
                stdout="",
                stderr=str(e),
                duration_seconds=duration,
                timed_out=False,
                error_message=str(e)
            )

    def run_parallel(
        self,
        tasks: List[Callable[[], Any]],
        max_workers: Optional[int] = None
    ) -> List[Any]:
        """Runs a list of callable tasks in parallel using a thread pool."""
        workers = max_workers or self.max_workers
        results = []

        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_task = {executor.submit(task): task for task in tasks}
            for future in as_completed(future_to_task):
                try:
                    results.append(future.result())
                except Exception as exc:
                    self.logger.error(f"Task generated an exception: {exc}")
                    results.append(exc)

        return results
