from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from unified_mcp.config import Settings
from unified_mcp.runtime.commands import ToolInputError
from unified_mcp.runtime.logs import write_http_log

_USER_AGENT = "unified-mcp-hashtopolis/0.1"
_DIRECT_TOKEN = object()
_token_cache: dict[tuple[str, str], tuple[str, int | None]] = {}


@dataclass(frozen=True)
class HashtopolisResource:
    name: str
    path: str
    expandables: tuple[str, ...]


_RESOURCES = {
    "agents": HashtopolisResource(
        name="agents",
        path="/ui/agents",
        expandables=("accessGroups", "agentstats"),
    ),
    "tasks": HashtopolisResource(
        name="tasks",
        path="/ui/tasks",
        expandables=(
            "assignedAgents",
            "crackerBinary",
            "crackerBinaryType",
            "hashlist",
            "speeds",
            "files",
        ),
    ),
    "hashlists": HashtopolisResource(
        name="hashlists",
        path="/ui/hashlists",
        expandables=("accessGroup", "hashType", "hashes", "tasks", "hashlists"),
    ),
}


class HashtopolisApiError(RuntimeError):
    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class HashtopolisClient:
    def __init__(self, settings: Settings, *, timeout_seconds: int | None = None) -> None:
        self.settings = settings
        self.api_url = resolve_hashtopolis_api_url(settings)
        self.verify_tls = settings.hashtopolis_verify_tls
        self.timeout_seconds = max(
            1,
            min(
                int(timeout_seconds or settings.hashtopolis_request_timeout_seconds),
                300,
            ),
        )

    def get_status(self) -> dict[str, object]:
        openapi_result = self._request(
            tool_name="hashtopolis_status",
            method="GET",
            path="/openapi.json",
            payload=None,
            use_auth=False,
            expected_statuses={200},
        )
        openapi_payload = openapi_result["json"] if isinstance(openapi_result["json"], dict) else {}

        auth_result: dict[str, object]
        probe_result: dict[str, object] | None = None
        probe_log_path = None
        if self.auth_mode == "none":
            auth_result = {
                "configured": False,
                "mode": "none",
                "message": "Set HASHTOPOLIS_API_TOKEN or HASHTOPOLIS_USERNAME/HASHTOPOLIS_PASSWORD.",
            }
        else:
            try:
                token_value, expires = self._get_bearer_token(force_refresh=False)
                auth_result = {
                    "configured": True,
                    "mode": self.auth_mode,
                    "ok": True,
                    "token_source": "configured" if token_value is _DIRECT_TOKEN else "minted",
                    "expires": expires,
                }
                probe = self._request(
                    tool_name="hashtopolis_status",
                    method="GET",
                    path="/ui/tasks",
                    payload={"maxResults": 1, "startsAt": 0},
                    use_auth=True,
                    expected_statuses={200, 403},
                )
                probe_result = {
                    "ok": probe["status_code"] == 200,
                    "status_code": probe["status_code"],
                    "resource": "tasks",
                    "authorized": probe["status_code"] == 200,
                }
                probe_log_path = probe["log"]["raw_log_path"]
            except HashtopolisApiError as exc:
                auth_result = {
                    "configured": True,
                    "mode": self.auth_mode,
                    "ok": False,
                    "error": str(exc),
                    "status_code": exc.status_code,
                }

        return {
            "tool": "hashtopolis_status",
            "api_url": self.api_url,
            "verify_tls": self.verify_tls,
            "auth_mode": self.auth_mode,
            "openapi": {
                "title": openapi_payload.get("info", {}).get("title"),
                "version": openapi_payload.get("info", {}).get("version"),
                "path_count": len(openapi_payload.get("paths", {}))
                if isinstance(openapi_payload.get("paths"), dict)
                else None,
            },
            "authentication": auth_result,
            "probe": probe_result,
            "log_paths": {
                "openapi": openapi_result["log"]["raw_log_path"],
                "probe": probe_log_path,
            },
        }

    def query_resource(
        self,
        *,
        tool_name: str,
        resource_name: str,
        item_id: int | None,
        filters: list[str] | None,
        expand: list[str] | None,
        ordering: list[str] | None,
        max_results: int,
        start_at: int,
    ) -> dict[str, object]:
        resource = get_hashtopolis_resource(resource_name)
        expand = _validate_expand(expand, resource.expandables)
        filters = _validate_query_list(filters, name="filters")
        ordering = _validate_query_list(ordering, name="ordering")
        max_results = max(1, min(int(max_results), 200))
        start_at = max(0, int(start_at))

        if item_id is not None:
            response = self._request(
                tool_name=tool_name,
                method="GET",
                path=f"{resource.path}/{int(item_id)}",
                payload={"expand": expand} if expand else None,
                use_auth=True,
                expected_statuses={200},
            )
            return {
                "tool": tool_name,
                "resource": resource.name,
                "mode": "get",
                "item_id": int(item_id),
                "expand": expand,
                "item": response["json"],
                "raw_log_path": response["log"]["raw_log_path"],
            }

        payload = build_collection_payload(
            filters=filters,
            expand=expand,
            ordering=ordering,
            max_results=max_results,
            start_at=start_at,
        )
        response = self._request(
            tool_name=tool_name,
            method="GET",
            path=resource.path,
            payload=payload,
            use_auth=True,
            expected_statuses={200},
        )
        document = response["json"] if isinstance(response["json"], dict) else {}
        values = document.get("values")
        if not isinstance(values, list):
            values = []
        return {
            "tool": tool_name,
            "resource": resource.name,
            "mode": "list",
            "filters": filters,
            "expand": expand,
            "ordering": ordering,
            "start_at": document.get("startAt", start_at),
            "max_results": document.get("maxResults", max_results),
            "total": document.get("total"),
            "is_last": document.get("isLast"),
            "returned": len(values),
            "items": values,
            "raw_log_path": response["log"]["raw_log_path"],
        }

    def assign_agent(
        self,
        *,
        agent_id: int,
        task_id: int | None,
    ) -> dict[str, object]:
        agent_id = int(agent_id)
        action = "assign" if task_id is not None else "unassign"
        if task_id is not None:
            path = "/helper/assignAgent"
            payload = {"agentId": agent_id, "taskId": int(task_id)}
        else:
            path = "/helper/unassignAgent"
            payload = {"agentId": agent_id}

        helper_response = self._request(
            tool_name="hashtopolis_assign_agent",
            method="POST",
            path=path,
            payload=payload,
            use_auth=True,
            expected_statuses={200},
        )
        agent_response = self._request(
            tool_name="hashtopolis_assign_agent",
            method="GET",
            path=f"/ui/agents/{agent_id}",
            payload=None,
            use_auth=True,
            expected_statuses={200},
        )

        task_document = None
        task_log_path = None
        if task_id is not None:
            task_response = self._request(
                tool_name="hashtopolis_assign_agent",
                method="GET",
                path=f"/ui/tasks/{int(task_id)}",
                payload=None,
                use_auth=True,
                expected_statuses={200},
            )
            task_document = task_response["json"]
            task_log_path = task_response["log"]["raw_log_path"]

        return {
            "tool": "hashtopolis_assign_agent",
            "action": action,
            "agent_id": agent_id,
            "task_id": int(task_id) if task_id is not None else None,
            "result": helper_response["json"],
            "agent": agent_response["json"],
            "task": task_document,
            "log_paths": {
                "action": helper_response["log"]["raw_log_path"],
                "agent": agent_response["log"]["raw_log_path"],
                "task": task_log_path,
            },
        }

    @property
    def auth_mode(self) -> str:
        if self.settings.hashtopolis_api_token:
            return "api_token"
        if self.settings.hashtopolis_username and self.settings.hashtopolis_password:
            return "basic_credentials"
        return "none"

    def _request(
        self,
        *,
        tool_name: str,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
        use_auth: bool,
        expected_statuses: set[int],
        retry_on_unauthorized: bool = True,
    ) -> dict[str, object]:
        url = f"{self.api_url}{path}"
        headers = {
            "Accept": "application/json, application/problem+json",
            "Content-Type": "application/json",
            "User-Agent": _USER_AGENT,
        }
        if use_auth:
            token, _expires = self._get_bearer_token(force_refresh=False)
            if token is _DIRECT_TOKEN:
                headers["Authorization"] = f"Bearer {self.settings.hashtopolis_api_token}"
            else:
                headers["Authorization"] = f"Bearer {token}"

        body_text = json.dumps(payload) if payload is not None else None
        started = time.monotonic()
        status_code, response_headers, response_body = self._perform_http_request(
            method=method,
            url=url,
            headers=headers,
            body_text=body_text,
        )
        duration = time.monotonic() - started
        log = write_http_log(
            settings=self.settings,
            tool_name=tool_name,
            method=method,
            url=url,
            request_headers=headers,
            request_body=body_text,
            status_code=status_code,
            response_headers=response_headers,
            response_body=response_body,
            duration_seconds=duration,
        )
        parsed = _parse_json_payload(response_body)

        if (
            status_code == 401
            and retry_on_unauthorized
            and use_auth
            and self.auth_mode == "basic_credentials"
        ):
            self._get_bearer_token(force_refresh=True)
            return self._request(
                tool_name=tool_name,
                method=method,
                path=path,
                payload=payload,
                use_auth=use_auth,
                expected_statuses=expected_statuses,
                retry_on_unauthorized=False,
            )

        if status_code not in expected_statuses:
            raise HashtopolisApiError(
                _hashtopolis_error_message(
                    status_code=status_code,
                    payload=parsed,
                    body_text=response_body,
                ),
                status_code=status_code,
            )

        return {
            "status_code": status_code,
            "headers": response_headers,
            "body": response_body,
            "json": parsed,
            "log": log,
        }

    def _perform_http_request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body_text: str | None,
    ) -> tuple[int, dict[str, str], str]:
        request = urllib.request.Request(
            url=url,
            data=body_text.encode("utf-8") if body_text is not None else None,
            headers=headers,
            method=method.upper(),
        )
        context = None
        if not self.verify_tls and url.lower().startswith("https://"):
            context = ssl._create_unverified_context()

        try:
            with urllib.request.urlopen(
                request,
                timeout=self.timeout_seconds,
                context=context,
            ) as response:
                body = response.read().decode("utf-8", errors="replace")
                return response.getcode(), dict(response.headers.items()), body
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            return exc.code, dict(exc.headers.items()), body
        except urllib.error.URLError as exc:
            raise HashtopolisApiError(f"Unable to reach Hashtopolis API at {url}: {exc.reason}") from exc
        except OSError as exc:
            raise HashtopolisApiError(f"Unable to reach Hashtopolis API at {url}: {exc}") from exc

    def _get_bearer_token(self, *, force_refresh: bool) -> tuple[object, int | None]:
        if self.auth_mode == "api_token":
            return _DIRECT_TOKEN, None
        if self.auth_mode != "basic_credentials":
            raise ToolInputError(
                "Hashtopolis credentials are not configured. Set HASHTOPOLIS_API_TOKEN "
                "or HASHTOPOLIS_USERNAME/HASHTOPOLIS_PASSWORD."
            )

        username = str(self.settings.hashtopolis_username)
        cache_key = (self.api_url, username)
        cached = _token_cache.get(cache_key)
        now = int(time.time())
        if (
            not force_refresh
            and cached is not None
            and (cached[1] is None or cached[1] > now + 30)
        ):
            return cached

        auth_value = base64.b64encode(
            f"{self.settings.hashtopolis_username}:{self.settings.hashtopolis_password}".encode(
                "utf-8"
            )
        ).decode("ascii")
        url = f"{self.api_url}/auth/token"
        headers = {
            "Accept": "application/json, application/problem+json",
            "Authorization": f"Basic {auth_value}",
            "User-Agent": _USER_AGENT,
        }
        started = time.monotonic()
        status_code, response_headers, response_body = self._perform_http_request(
            method="POST",
            url=url,
            headers=headers,
            body_text=None,
        )
        duration = time.monotonic() - started
        write_http_log(
            settings=self.settings,
            tool_name="hashtopolis_authenticate",
            method="POST",
            url=url,
            request_headers=headers,
            request_body=None,
            status_code=status_code,
            response_headers=response_headers,
            response_body=response_body,
            duration_seconds=duration,
        )
        parsed = _parse_json_payload(response_body)
        if status_code != 201 or not isinstance(parsed, dict) or "token" not in parsed:
            raise HashtopolisApiError(
                _hashtopolis_error_message(
                    status_code=status_code,
                    payload=parsed,
                    body_text=response_body,
                ),
                status_code=status_code,
            )
        cached_value = (parsed["token"], _safe_int(parsed.get("expires")))
        _token_cache[cache_key] = cached_value
        return cached_value


def resolve_hashtopolis_api_url(settings: Settings) -> str:
    raw = settings.hashtopolis_api_url or settings.hashtopolis_server_url
    if not raw:
        raise ToolInputError(
            "Hashtopolis is not configured. Set HASHTOPOLIS_API_URL or HASHTOPOLIS_SERVER_URL."
        )
    return normalize_hashtopolis_api_url(raw)


def normalize_hashtopolis_api_url(value: str) -> str:
    normalized = value.strip().rstrip("/")
    if not normalized:
        raise ToolInputError("Hashtopolis API URL cannot be empty.")

    for suffix in ("/openapi.json", "/auth/token"):
        if normalized.endswith(suffix):
            normalized = normalized[: -len(suffix)]

    if normalized.endswith("/api/v2"):
        return normalized
    return normalized + "/api/v2"


def get_hashtopolis_resource(name: str) -> HashtopolisResource:
    key = name.strip().lower()
    if key not in _RESOURCES:
        raise ToolInputError(
            f"Unknown Hashtopolis resource {name!r}. Choose from: {', '.join(sorted(_RESOURCES))}."
        )
    return _RESOURCES[key]


def build_collection_payload(
    *,
    filters: list[str] | None,
    expand: list[str] | None,
    ordering: list[str] | None,
    max_results: int,
    start_at: int,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "maxResults": max(1, min(int(max_results), 200)),
        "startsAt": max(0, int(start_at)),
    }
    if filters:
        payload["filter"] = filters
    if expand:
        payload["expand"] = expand
    if ordering:
        payload["ordering"] = ordering
    return payload


def _validate_expand(expand: list[str] | None, valid: tuple[str, ...]) -> list[str]:
    if not expand:
        return []
    requested = _validate_query_list(expand, name="expand")
    invalid = [value for value in requested if value not in valid]
    if invalid:
        raise ToolInputError(
            f"Unsupported expand value(s): {', '.join(invalid)}. Allowed: {', '.join(valid)}."
        )
    return requested


def _validate_query_list(values: list[str] | None, *, name: str) -> list[str]:
    if not values:
        return []
    normalized = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ToolInputError(f"{name} must be a list of non-empty strings.")
        normalized.append(value.strip())
    return normalized


def _parse_json_payload(body_text: str) -> dict[str, object] | list[object] | None:
    if not body_text.strip():
        return None
    try:
        return json.loads(body_text)
    except json.JSONDecodeError:
        return None


def _safe_int(value: object) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _hashtopolis_error_message(
    *,
    status_code: int | None,
    payload: dict[str, object] | list[object] | None,
    body_text: str,
) -> str:
    if isinstance(payload, dict):
        for key in ("detail", "message", "title"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return f"Hashtopolis API request failed with status {status_code}: {value.strip()}"
    clipped = body_text.strip().replace("\r", " ").replace("\n", " ")
    if len(clipped) > 300:
        clipped = clipped[:297] + "..."
    if clipped:
        return f"Hashtopolis API request failed with status {status_code}: {clipped}"
    return f"Hashtopolis API request failed with status {status_code}."
