from __future__ import annotations

from typing import Any

from unified_mcp.config import Settings
from unified_mcp.runtime.hashtopolis import HashtopolisClient


def register(mcp: Any, settings: Settings) -> None:
    @mcp.tool()
    def hashtopolis_status(timeout_seconds: int | None = None) -> dict[str, object]:
        """Check Hashtopolis API configuration, OpenAPI reachability, and auth status."""
        return HashtopolisClient(settings, timeout_seconds=timeout_seconds).get_status()

    @mcp.tool()
    def hashtopolis_agents(
        agent_id: int | None = None,
        filters: list[str] | None = None,
        expand: list[str] | None = None,
        ordering: list[str] | None = None,
        max_results: int = 25,
        start_at: int = 0,
        timeout_seconds: int | None = None,
    ) -> dict[str, object]:
        """List agents or fetch a single agent by ID."""
        return HashtopolisClient(settings, timeout_seconds=timeout_seconds).query_resource(
            tool_name="hashtopolis_agents",
            resource_name="agents",
            item_id=agent_id,
            filters=filters,
            expand=expand,
            ordering=ordering,
            max_results=max_results,
            start_at=start_at,
        )

    @mcp.tool()
    def hashtopolis_tasks(
        task_id: int | None = None,
        filters: list[str] | None = None,
        expand: list[str] | None = None,
        ordering: list[str] | None = None,
        max_results: int = 25,
        start_at: int = 0,
        timeout_seconds: int | None = None,
    ) -> dict[str, object]:
        """List tasks or fetch a single task by ID."""
        return HashtopolisClient(settings, timeout_seconds=timeout_seconds).query_resource(
            tool_name="hashtopolis_tasks",
            resource_name="tasks",
            item_id=task_id,
            filters=filters,
            expand=expand,
            ordering=ordering,
            max_results=max_results,
            start_at=start_at,
        )

    @mcp.tool()
    def hashtopolis_hashlists(
        hashlist_id: int | None = None,
        filters: list[str] | None = None,
        expand: list[str] | None = None,
        ordering: list[str] | None = None,
        max_results: int = 25,
        start_at: int = 0,
        timeout_seconds: int | None = None,
    ) -> dict[str, object]:
        """List hashlists or fetch a single hashlist by ID."""
        return HashtopolisClient(settings, timeout_seconds=timeout_seconds).query_resource(
            tool_name="hashtopolis_hashlists",
            resource_name="hashlists",
            item_id=hashlist_id,
            filters=filters,
            expand=expand,
            ordering=ordering,
            max_results=max_results,
            start_at=start_at,
        )

    @mcp.tool()
    def hashtopolis_assign_agent(
        agent_id: int,
        task_id: int | None = None,
        timeout_seconds: int | None = None,
    ) -> dict[str, object]:
        """Assign an agent to a task, or unassign it when task_id is omitted."""
        return HashtopolisClient(settings, timeout_seconds=timeout_seconds).assign_agent(
            agent_id=agent_id,
            task_id=task_id,
        )
