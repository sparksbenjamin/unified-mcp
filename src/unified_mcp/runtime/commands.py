from __future__ import annotations

import asyncio
import time
from shutil import which

from unified_mcp.config import Settings
from unified_mcp.runtime.logs import write_command_log


class ToolInputError(ValueError):
    """Raised when an MCP tool receives an invalid request."""


def require_binary(binary: str) -> None:
    if which(binary) is None:
        raise ToolInputError(f"Required binary is not available in this container: {binary}")


def clamp_timeout(settings: Settings, timeout_seconds: int | None) -> int:
    requested = timeout_seconds or settings.command_timeout_seconds
    return max(1, min(int(requested), settings.command_timeout_seconds))


async def run_command(
    *,
    settings: Settings,
    tool_name: str,
    command: list[str],
    timeout_seconds: int | None = None,
) -> dict[str, object]:
    if not command:
        raise ToolInputError("Command cannot be empty.")

    timeout = clamp_timeout(settings, timeout_seconds)
    started = time.monotonic()
    process = await asyncio.create_subprocess_exec(
        *command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    timed_out = False
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except TimeoutError:
        timed_out = True
        process.kill()
        stdout_bytes, stderr_bytes = await process.communicate()

    duration = time.monotonic() - started
    stdout = stdout_bytes.decode("utf-8", errors="replace")
    stderr = stderr_bytes.decode("utf-8", errors="replace")
    metadata = write_command_log(
        settings=settings,
        tool_name=tool_name,
        command=command,
        stdout=stdout,
        stderr=stderr,
        exit_code=process.returncode,
        timed_out=timed_out,
        duration_seconds=duration,
    )
    return {
        "command": command,
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "duration_seconds": round(duration, 3),
        "stdout": stdout,
        "stderr": stderr,
        "log": metadata,
    }
