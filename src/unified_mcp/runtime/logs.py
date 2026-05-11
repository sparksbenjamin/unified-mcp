from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from unified_mcp.config import Settings


def _safe_name(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", value).strip("._") or "tool"


def write_command_log(
    *,
    settings: Settings,
    tool_name: str,
    command: list[str],
    stdout: str,
    stderr: str,
    exit_code: int | None,
    timed_out: bool,
    duration_seconds: float,
) -> dict[str, object]:
    settings.ensure_data_dirs()
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{timestamp}-{uuid4().hex[:10]}"
    log_dir = settings.data_dir / "logs" / settings.persona / _safe_name(tool_name)
    log_dir.mkdir(parents=True, exist_ok=True)

    raw_path = log_dir / f"{run_id}.log"
    meta_path = log_dir / f"{run_id}.json"
    raw_path.write_text(
        "\n".join(
            [
                "$ " + " ".join(command),
                "",
                "## STDOUT",
                stdout,
                "",
                "## STDERR",
                stderr,
            ]
        ),
        encoding="utf-8",
        errors="replace",
    )

    metadata = {
        "run_id": run_id,
        "tool": tool_name,
        "persona": settings.persona,
        "command": command,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_seconds": round(duration_seconds, 3),
        "stdout_bytes": len(stdout.encode("utf-8", errors="replace")),
        "stderr_bytes": len(stderr.encode("utf-8", errors="replace")),
        "raw_log_path": str(raw_path),
    }
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    metadata["metadata_path"] = str(meta_path)
    return metadata


def write_http_log(
    *,
    settings: Settings,
    tool_name: str,
    method: str,
    url: str,
    request_headers: dict[str, str],
    request_body: str | None,
    status_code: int | None,
    response_headers: dict[str, str],
    response_body: str,
    duration_seconds: float,
) -> dict[str, object]:
    settings.ensure_data_dirs()
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{timestamp}-{uuid4().hex[:10]}"
    log_dir = settings.data_dir / "logs" / settings.persona / _safe_name(tool_name)
    log_dir.mkdir(parents=True, exist_ok=True)

    redacted_request_headers = _redact_headers(request_headers)
    redacted_response_headers = _redact_headers(response_headers)

    raw_path = log_dir / f"{run_id}.http.log"
    meta_path = log_dir / f"{run_id}.http.json"
    raw_path.write_text(
        "\n".join(
            [
                f"{method.upper()} {url}",
                "",
                "## REQUEST HEADERS",
                json.dumps(redacted_request_headers, indent=2, sort_keys=True),
                "",
                "## REQUEST BODY",
                request_body or "",
                "",
                f"## RESPONSE STATUS {status_code}",
                json.dumps(redacted_response_headers, indent=2, sort_keys=True),
                "",
                "## RESPONSE BODY",
                response_body,
            ]
        ),
        encoding="utf-8",
        errors="replace",
    )

    metadata = {
        "run_id": run_id,
        "tool": tool_name,
        "persona": settings.persona,
        "method": method.upper(),
        "url": url,
        "status_code": status_code,
        "duration_seconds": round(duration_seconds, 3),
        "response_bytes": len(response_body.encode("utf-8", errors="replace")),
        "raw_log_path": str(raw_path),
    }
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    metadata["metadata_path"] = str(meta_path)
    return metadata


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    redacted = {}
    for key, value in headers.items():
        if key.lower() in {"authorization", "proxy-authorization"}:
            redacted[key] = "[redacted]"
        else:
            redacted[key] = value
    return redacted
