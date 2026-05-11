from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _csv(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _bool_env(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    persona: str
    transport: str
    host: str
    port: int
    path: str | None
    data_dir: Path
    command_timeout_seconds: int
    worker_default_image: str
    worker_image_allowlist: tuple[str, ...]
    allow_arbitrary_worker_volumes: bool
    allowed_targets: tuple[str, ...]
    hashtopolis_server_url: str | None
    hashtopolis_api_url: str | None
    hashtopolis_api_token: str | None
    hashtopolis_username: str | None
    hashtopolis_password: str | None
    hashtopolis_verify_tls: bool
    hashtopolis_request_timeout_seconds: int

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            persona=os.getenv("LAB_PERSONA", "architect").strip().lower(),
            transport=os.getenv("MCP_TRANSPORT", "stdio").strip().lower(),
            host=os.getenv("MCP_HOST", "0.0.0.0").strip(),
            port=int(os.getenv("MCP_PORT", "8000")),
            path=os.getenv("MCP_PATH") or None,
            data_dir=Path(os.getenv("LAB_DATA_DIR", "/data/research")).expanduser(),
            command_timeout_seconds=int(os.getenv("COMMAND_TIMEOUT_SECONDS", "900")),
            worker_default_image=os.getenv("WORKER_DEFAULT_IMAGE", "unified-mcp-worker:latest"),
            worker_image_allowlist=_csv(
                os.getenv("WORKER_IMAGE_ALLOWLIST", "unified-mcp-worker:latest")
            ),
            allow_arbitrary_worker_volumes=_bool_env(
                os.getenv("ALLOW_ARBITRARY_WORKER_VOLUMES"), default=False
            ),
            allowed_targets=_csv(os.getenv("LAB_ALLOWED_TARGETS")),
            hashtopolis_server_url=(
                os.getenv("HASHTOPOLIS_SERVER_URL") or os.getenv("HASHTOPOLIS_URL") or None
            ),
            hashtopolis_api_url=os.getenv("HASHTOPOLIS_API_URL") or None,
            hashtopolis_api_token=(
                os.getenv("HASHTOPOLIS_API_TOKEN") or os.getenv("HASHTOPOLIS_API_KEY") or None
            ),
            hashtopolis_username=os.getenv("HASHTOPOLIS_USERNAME") or None,
            hashtopolis_password=os.getenv("HASHTOPOLIS_PASSWORD") or None,
            hashtopolis_verify_tls=_bool_env(os.getenv("HASHTOPOLIS_VERIFY_TLS"), default=True),
            hashtopolis_request_timeout_seconds=int(
                os.getenv("HASHTOPOLIS_REQUEST_TIMEOUT_SECONDS", "30")
            ),
        )

    def ensure_data_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "logs").mkdir(parents=True, exist_ok=True)
        (self.data_dir / "fuzz_cases").mkdir(parents=True, exist_ok=True)

    def is_worker_image_allowed(self, image: str) -> bool:
        return "*" in self.worker_image_allowlist or image in self.worker_image_allowlist
