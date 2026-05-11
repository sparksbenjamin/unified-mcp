from __future__ import annotations

from pathlib import Path
from shutil import which
from typing import Any

from unified_mcp.config import Settings
from unified_mcp.personas.catalog import PERSONA_CATALOG
from unified_mcp.runtime.docker import run_worker_container


def register(mcp: Any, settings: Settings) -> None:
    @mcp.tool()
    def lab_status() -> dict[str, object]:
        """Return a concise health view for the lab container."""
        settings.ensure_data_dirs()
        docker_socket = Path("/var/run/docker.sock")
        return {
            "persona": settings.persona,
            "transport": settings.transport,
            "data_dir": str(settings.data_dir),
            "data_dir_exists": settings.data_dir.exists(),
            "docker_socket_mounted": docker_socket.exists(),
            "binaries": {
                "docker": which("docker") is not None,
                "nmap": which("nmap") is not None,
                "masscan": which("masscan") is not None,
                "naabu": which("naabu") is not None,
                "go": which("go") is not None,
            },
            "worker_default_image": settings.worker_default_image,
            "worker_image_allowlist": list(settings.worker_image_allowlist),
        }

    @mcp.tool()
    def persona_manifest() -> dict[str, dict[str, object]]:
        """Show the available personas and the tools each one exposes."""
        return {
            name: {
                "name": meta.name,
                "description": meta.description,
                "tools": list(meta.tools),
            }
            for name, meta in PERSONA_CATALOG.items()
        }

    @mcp.tool()
    async def run_worker(
        command: list[str],
        image: str | None = None,
        timeout_seconds: int | None = None,
        network: str = "none",
        environment: dict[str, str] | None = None,
        volumes: list[str] | None = None,
    ) -> dict[str, object]:
        """Run an ephemeral Docker worker and return a concise execution summary."""
        return await run_worker_container(
            settings=settings,
            image=image or settings.worker_default_image,
            command=command,
            timeout_seconds=timeout_seconds,
            network=network,
            environment=environment,
            volumes=volumes,
        )
