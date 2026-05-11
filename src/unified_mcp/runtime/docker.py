from __future__ import annotations

import re
from pathlib import Path

from unified_mcp.config import Settings
from unified_mcp.runtime.commands import ToolInputError, require_binary, run_command

_ENV_KEY = re.compile(r"^[A-Z_][A-Z0-9_]*$")


def _validate_command(command: list[str]) -> None:
    if not command:
        raise ToolInputError("Worker command cannot be empty.")
    if any(not isinstance(item, str) or not item for item in command):
        raise ToolInputError("Worker command must be a list of non-empty strings.")


def _validate_volume(settings: Settings, volume: str) -> str:
    parts = volume.split(":")
    if len(parts) not in {2, 3}:
        raise ToolInputError("Worker volumes must use host_path:container_path[:ro|rw].")
    host_path = Path(parts[0]).expanduser().resolve()
    data_dir = settings.data_dir.expanduser().resolve()
    if not settings.allow_arbitrary_worker_volumes and not host_path.is_relative_to(data_dir):
        raise ToolInputError(
            f"Worker volume host path must live under {data_dir}; "
            "set ALLOW_ARBITRARY_WORKER_VOLUMES=true to override."
        )
    return ":".join([str(host_path), *parts[1:]])


async def run_worker_container(
    *,
    settings: Settings,
    image: str,
    command: list[str],
    timeout_seconds: int | None,
    network: str,
    environment: dict[str, str] | None,
    volumes: list[str] | None,
) -> dict[str, object]:
    require_binary("docker")
    _validate_command(command)

    if not settings.is_worker_image_allowed(image):
        raise ToolInputError(
            f"Worker image {image!r} is not in WORKER_IMAGE_ALLOWLIST: "
            f"{', '.join(settings.worker_image_allowlist)}"
        )

    docker_command = [
        "docker",
        "run",
        "--rm",
        "--network",
        network,
        "-v",
        f"{settings.data_dir.resolve()}:/data/research:rw",
    ]

    for key, value in (environment or {}).items():
        if not _ENV_KEY.match(key):
            raise ToolInputError(f"Invalid environment variable name for worker: {key}")
        docker_command.extend(["-e", f"{key}={value}"])

    for volume in volumes or []:
        docker_command.extend(["-v", _validate_volume(settings, volume)])

    docker_command.append(image)
    docker_command.extend(command)

    result = await run_command(
        settings=settings,
        tool_name="run_worker",
        command=docker_command,
        timeout_seconds=timeout_seconds,
    )
    return {
        "image": image,
        "network": network,
        "command": command,
        "exit_code": result["exit_code"],
        "timed_out": result["timed_out"],
        "duration_seconds": result["duration_seconds"],
        "stdout_lines": len(str(result["stdout"]).splitlines()),
        "stderr_lines": len(str(result["stderr"]).splitlines()),
        "raw_log_path": result["log"]["raw_log_path"],
    }
