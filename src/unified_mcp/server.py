from __future__ import annotations

import argparse
import sys
import warnings

try:
    from authlib.deprecate import AuthlibDeprecationWarning
except ImportError:  # pragma: no cover - authlib is supplied by fastmcp at runtime.
    AuthlibDeprecationWarning = DeprecationWarning

warnings.filterwarnings("ignore", category=AuthlibDeprecationWarning)
from fastmcp import FastMCP

from unified_mcp.config import Settings
from unified_mcp.personas import get_persona, register_persona


def build_mcp(settings: Settings | None = None) -> FastMCP:
    settings = settings or Settings.from_env()
    persona = get_persona(settings.persona)
    mcp = FastMCP(f"Lab-{persona.name}")
    register_persona(mcp, settings)
    return mcp


def run_mcp(mcp: FastMCP, settings: Settings) -> None:
    if settings.transport == "stdio":
        mcp.run()
        return

    if settings.transport in {"sse", "http", "streamable-http"}:
        kwargs: dict[str, object] = {
            "transport": settings.transport,
            "host": settings.host,
            "port": settings.port,
        }
        if settings.path:
            kwargs["path"] = settings.path
        mcp.run(**kwargs)
        return

    supported = "stdio, sse, http, streamable-http"
    raise ValueError(f"Unsupported MCP_TRANSPORT={settings.transport!r}; use one of: {supported}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the unified MCP server.")
    parser.add_argument("--persona", help="Override LAB_PERSONA for this process.")
    parser.add_argument("--transport", help="Override MCP_TRANSPORT for this process.")
    parser.add_argument("--host", help="Override MCP_HOST for HTTP/SSE transports.")
    parser.add_argument("--port", type=int, help="Override MCP_PORT for HTTP/SSE transports.")
    args = parser.parse_args(argv)

    settings = Settings.from_env()
    settings = Settings(
        persona=(args.persona or settings.persona).lower(),
        transport=(args.transport or settings.transport).lower(),
        host=args.host or settings.host,
        port=args.port or settings.port,
        path=settings.path,
        data_dir=settings.data_dir,
        command_timeout_seconds=settings.command_timeout_seconds,
        worker_default_image=settings.worker_default_image,
        worker_image_allowlist=settings.worker_image_allowlist,
        allow_arbitrary_worker_volumes=settings.allow_arbitrary_worker_volumes,
        allowed_targets=settings.allowed_targets,
        hashtopolis_server_url=settings.hashtopolis_server_url,
        hashtopolis_api_url=settings.hashtopolis_api_url,
        hashtopolis_api_token=settings.hashtopolis_api_token,
        hashtopolis_username=settings.hashtopolis_username,
        hashtopolis_password=settings.hashtopolis_password,
        hashtopolis_verify_tls=settings.hashtopolis_verify_tls,
        hashtopolis_request_timeout_seconds=settings.hashtopolis_request_timeout_seconds,
    )
    settings.ensure_data_dirs()
    mcp = build_mcp(settings)
    run_mcp(mcp, settings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
