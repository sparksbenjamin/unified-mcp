import pytest

from unified_mcp.runtime.commands import ToolInputError
from unified_mcp.runtime.hashtopolis import (
    build_collection_payload,
    get_hashtopolis_resource,
    normalize_hashtopolis_api_url,
)


def test_normalize_hashtopolis_api_url_appends_v2_suffix() -> None:
    assert normalize_hashtopolis_api_url("https://hash.example.local") == (
        "https://hash.example.local/api/v2"
    )


def test_normalize_hashtopolis_api_url_accepts_existing_v2_path() -> None:
    assert normalize_hashtopolis_api_url("https://hash.example.local/api/v2/") == (
        "https://hash.example.local/api/v2"
    )


def test_build_collection_payload_keeps_filters_expand_and_ordering() -> None:
    payload = build_collection_payload(
        filters=["taskName=demo"],
        expand=["hashlist", "speeds"],
        ordering=["priority DESC"],
        max_results=75,
        start_at=10,
    )

    assert payload == {
        "filter": ["taskName=demo"],
        "expand": ["hashlist", "speeds"],
        "ordering": ["priority DESC"],
        "maxResults": 75,
        "startsAt": 10,
    }


def test_get_hashtopolis_resource_rejects_unknown_resource() -> None:
    with pytest.raises(ToolInputError):
        get_hashtopolis_resource("unknown")
