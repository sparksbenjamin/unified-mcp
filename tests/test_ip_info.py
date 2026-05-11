import ipaddress

import pytest

from unified_mcp.runtime.commands import ToolInputError
from unified_mcp.runtime.ipinfo import (
    CloudRangeEntry,
    ProviderFeed,
    extract_azure_download_url,
    infer_provider_hints_from_rdap,
    match_provider_feed,
    normalize_provider_list,
    select_rdap_service_url,
    summarize_rdap_payload,
)


def test_normalize_provider_list_accepts_aliases_and_deduplicates() -> None:
    normalized = normalize_provider_list(["AWS", "amazon", "Google", "do"])
    assert normalized == ["aws", "gcp", "digitalocean"]


def test_normalize_provider_list_rejects_unknown_values() -> None:
    with pytest.raises(ToolInputError):
        normalize_provider_list(["unknown-cloud"])


def test_extract_azure_download_url_finds_current_json() -> None:
    html = """
    <a href="https://download.microsoft.com/download/7/1/d/example/ServiceTags_Public_20260504.json">
      Download
    </a>
    """
    assert extract_azure_download_url(html) == (
        "https://download.microsoft.com/download/7/1/d/example/ServiceTags_Public_20260504.json"
    )


def test_match_provider_feed_prefers_more_specific_prefixes() -> None:
    feed = ProviderFeed(
        provider="gcp",
        display_name="Google",
        documentation_url=None,
        sources=(),
        entries=(
            CloudRangeEntry(
                network=ipaddress.ip_network("8.8.0.0/16"),
                metadata={"source": "goog.json", "service": "Google"},
            ),
            CloudRangeEntry(
                network=ipaddress.ip_network("8.8.8.0/24"),
                metadata={"source": "cloud.json", "service": "Google Cloud"},
            ),
        ),
    )

    matched = match_provider_feed(ipaddress.ip_address("8.8.8.8"), feed)

    assert matched["matched"] is True
    assert matched["matches"][0]["cidr"] == "8.8.8.0/24"
    assert matched["matches"][1]["cidr"] == "8.8.0.0/16"


def test_select_rdap_service_url_uses_most_specific_match() -> None:
    services = (
        (ipaddress.ip_network("8.0.0.0/8"), "https://rdap.arin.net/registry"),
        (ipaddress.ip_network("8.8.8.0/24"), "https://rdap.example.net"),
    )
    selected = select_rdap_service_url(ipaddress.ip_address("8.8.8.8"), services)
    assert selected == "https://rdap.example.net"


def test_summarize_rdap_payload_shapes_contacts_and_asns() -> None:
    payload = {
        "handle": "NET-8-8-8-0-2",
        "name": "GOGL",
        "type": "DIRECT ALLOCATION",
        "ipVersion": "v4",
        "startAddress": "8.8.8.0",
        "endAddress": "8.8.8.255",
        "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
        "status": ["active"],
        "port43": "whois.arin.net",
        "arin_originas0_originautnums": [15169],
        "entities": [
            {
                "handle": "GOGL",
                "roles": ["registrant"],
                "vcardArray": [
                    "vcard",
                    [
                        ["fn", {}, "text", "Google LLC"],
                        ["org", {}, "text", "Google LLC"],
                        ["email", {}, "text", "noc@google.com"],
                    ],
                ],
            }
        ],
        "events": [{"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"}],
        "remarks": [{"title": "Registration Comments", "description": ["Line 1", "Line 2"]}],
        "links": [{"href": "https://rdap.arin.net/registry/ip/8.8.8.8"}],
    }

    summary = summarize_rdap_payload(
        payload,
        registry="arin",
        query_url="https://rdap.arin.net/registry/ip/8.8.8.8",
    )

    assert summary["registry"] == "arin"
    assert summary["cidrs"] == ["8.8.8.0/24"]
    assert summary["origin_asns"] == [15169]
    assert summary["entities"][0]["name"] == "Google LLC"
    assert summary["remarks"][0]["description"] == "Line 1 Line 2"


def test_infer_provider_hints_from_rdap_uses_org_metadata() -> None:
    hints = infer_provider_hints_from_rdap(
        {
            "name": "GOGL",
            "entities": [{"organization": "Google LLC", "email": "noc@google.com"}],
        }
    )

    assert hints == [
        {
            "provider": "gcp",
            "display_name": "Google",
            "source": "rdap",
            "matched_terms": ["google"],
        }
    ]
