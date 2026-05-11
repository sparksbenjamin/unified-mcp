from __future__ import annotations

import asyncio
import csv
import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from html import unescape
from typing import Any

from unified_mcp.config import Settings
from unified_mcp.runtime.commands import ToolInputError

_DEFAULT_PROVIDERS = (
    "aws",
    "azure",
    "gcp",
    "oci",
    "cloudflare",
    "digitalocean",
)
_PROVIDER_ALIASES = {
    "amazon": "aws",
    "amazon-web-services": "aws",
    "aws": "aws",
    "azure": "azure",
    "cloudflare": "cloudflare",
    "cf": "cloudflare",
    "digitalocean": "digitalocean",
    "do": "digitalocean",
    "gcp": "gcp",
    "google": "gcp",
    "google-cloud": "gcp",
    "microsoft": "azure",
    "oci": "oci",
    "oracle": "oci",
    "oracle-cloud": "oci",
}
_HTTP_HEADERS = {
    "Accept": "application/json,text/plain,text/csv,text/html,*/*",
    "User-Agent": "Mozilla/5.0 (compatible; unified-mcp/0.1)",
}
_PROVIDER_CACHE_TTL_SECONDS = 12 * 60 * 60
_RDAP_CACHE_TTL_SECONDS = 24 * 60 * 60

_AWS_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
_AWS_DOCS_URL = "https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html"
_AZURE_DETAILS_URL = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
_AZURE_DOCS_URL = (
    "https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview"
)
_AZURE_DOWNLOAD_RE = re.compile(
    r"https://download\.microsoft\.com/download/[^\"' ]*ServiceTags_Public_[0-9]{8}\.json",
    re.IGNORECASE,
)
_GCP_CLOUD_URL = "https://www.gstatic.com/ipranges/cloud.json"
_GCP_GOOG_URL = "https://www.gstatic.com/ipranges/goog.json"
_GCP_DOCS_URL = "https://docs.cloud.google.com/appengine/docs/standard/outbound-ip-addresses"
_OCI_URL = "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"
_OCI_DOCS_URL = "https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm"
_CLOUDFLARE_URL = "https://api.cloudflare.com/client/v4/ips"
_CLOUDFLARE_DOCS_URL = "https://developers.cloudflare.com/api/resources/ips/"
_DIGITALOCEAN_URL = "https://digitalocean.com/geo/google.csv"
_DIGITALOCEAN_DOCS_URL = "https://docs.digitalocean.com/platform/"
_RDAP_BOOTSTRAP_URLS = {
    4: "https://data.iana.org/rdap/ipv4.json",
    6: "https://data.iana.org/rdap/ipv6.json",
}
_PROVIDER_HINT_KEYWORDS = {
    "aws": ("amazon", "aws"),
    "azure": ("microsoft", "azure"),
    "gcp": ("google", "alphabet"),
    "oci": ("oracle",),
    "cloudflare": ("cloudflare",),
    "digitalocean": ("digitalocean",),
}

_provider_cache: dict[str, tuple[float, "ProviderFeed"]] = {}
_provider_cache_lock = asyncio.Lock()
_rdap_bootstrap_cache: dict[int, tuple[float, tuple[tuple[ipaddress._BaseNetwork, str], ...]]] = {}
_rdap_bootstrap_lock = asyncio.Lock()


@dataclass(frozen=True)
class FeedSource:
    name: str
    url: str
    published: str | None = None
    metadata: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class CloudRangeEntry:
    network: ipaddress._BaseNetwork
    metadata: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class ProviderFeed:
    provider: str
    display_name: str
    documentation_url: str | None
    sources: tuple[FeedSource, ...]
    entries: tuple[CloudRangeEntry, ...]
    warnings: tuple[str, ...] = ()


class FeedFetchError(RuntimeError):
    """Raised when a remote range feed cannot be fetched or parsed."""


async def lookup_ip_info(
    *,
    settings: Settings,
    ip: str,
    providers: list[str] | None,
    include_rdap: bool,
    include_ptr: bool,
    request_timeout_seconds: int,
) -> dict[str, object]:
    address = _validate_ip(ip, settings)
    timeout = max(1, min(int(request_timeout_seconds), 60))
    selected_providers = normalize_provider_list(providers)
    warnings: list[str] = []

    reverse_dns_task = (
        asyncio.create_task(_reverse_dns_lookup(address, timeout)) if include_ptr else None
    )
    cloud_task = (
        asyncio.create_task(_match_cloud_providers(address, selected_providers, timeout))
        if selected_providers
        else None
    )
    rdap_task = None
    if include_rdap:
        if address.is_global:
            rdap_task = asyncio.create_task(_lookup_rdap(address, timeout))
        else:
            warnings.append("RDAP lookup skipped for a non-global or special-use IP address.")

    reverse_dns = await reverse_dns_task if reverse_dns_task else None
    rdap = await rdap_task if rdap_task else None
    cloud = await cloud_task if cloud_task else {
        "matched": False,
        "matched_providers": [],
        "providers_checked": [],
        "providers": [],
        "organization_hints": [],
        "warnings": [],
    }
    cloud["organization_hints"] = infer_provider_hints_from_rdap(rdap)
    warnings.extend(cloud.get("warnings", []))
    if reverse_dns and reverse_dns.get("error"):
        warnings.append(f"Reverse DNS lookup failed: {reverse_dns['error']}")
    if rdap and rdap.get("error"):
        warnings.append(f"RDAP lookup failed: {rdap['error']}")

    return {
        "tool": "ip_info",
        "ip": str(address),
        "version": address.version,
        "classification": classify_ip(address),
        "traits": describe_ip_traits(address),
        "reverse_pointer": address.reverse_pointer,
        "reverse_dns": reverse_dns,
        "rdap": rdap,
        "cloud": cloud,
        "warnings": _dedupe_preserve_order(warnings),
    }


def normalize_provider_list(providers: list[str] | None) -> list[str]:
    if not providers:
        return list(_DEFAULT_PROVIDERS)

    normalized: list[str] = []
    unknown: list[str] = []
    for provider in providers:
        key = _PROVIDER_ALIASES.get(provider.strip().lower())
        if not key:
            unknown.append(provider)
            continue
        if key not in normalized:
            normalized.append(key)

    if unknown:
        supported = ", ".join(_DEFAULT_PROVIDERS)
        raise ToolInputError(
            f"Unknown providers: {', '.join(sorted(unknown))}. Supported values: {supported}."
        )
    return normalized


def extract_azure_download_url(page_html: str) -> str | None:
    match = _AZURE_DOWNLOAD_RE.search(unescape(page_html))
    if not match:
        return None
    return match.group(0)


def classify_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if address.is_unspecified:
        return "unspecified"
    if address.is_loopback:
        return "loopback"
    if address.is_multicast:
        return "multicast"
    if address.is_link_local:
        return "link-local"
    if address.is_private:
        return "private"
    if address.is_reserved:
        return "reserved"
    if address.is_global:
        return "global"
    return "special-use"


def describe_ip_traits(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, object]:
    return {
        "compressed": str(address),
        "exploded": address.exploded,
        "is_global": address.is_global,
        "is_private": address.is_private,
        "is_reserved": address.is_reserved,
        "is_loopback": address.is_loopback,
        "is_multicast": address.is_multicast,
        "is_link_local": address.is_link_local,
        "is_unspecified": address.is_unspecified,
    }


async def _reverse_dns_lookup(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    timeout_seconds: int,
) -> dict[str, object]:
    try:
        host, aliases, addresses = await asyncio.wait_for(
            asyncio.to_thread(socket.gethostbyaddr, str(address)),
            timeout=timeout_seconds,
        )
    except (OSError, TimeoutError) as exc:
        return {"hostnames": [], "error": str(exc)}

    hostnames = sorted({host, *aliases})
    resolved_addresses = sorted(set(addresses))
    return {
        "hostnames": hostnames,
        "forward_addresses": resolved_addresses,
        "forward_confirms_input": str(address) in resolved_addresses,
    }


async def _lookup_rdap(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    timeout_seconds: int,
) -> dict[str, object]:
    services = await _load_rdap_bootstrap(address.version, timeout_seconds)
    base_url = select_rdap_service_url(address, services)
    if not base_url:
        return {"error": "No RDAP bootstrap service was found for the requested IP address."}

    query_url = f"{base_url.rstrip('/')}/ip/{address}"
    registry = _registry_name(base_url)
    try:
        payload = await _fetch_json(query_url, timeout_seconds)
    except FeedFetchError as exc:
        return {"registry": registry, "query_url": query_url, "error": str(exc)}
    return summarize_rdap_payload(payload, registry=registry, query_url=query_url)


async def _load_rdap_bootstrap(
    version: int,
    timeout_seconds: int,
) -> tuple[tuple[ipaddress._BaseNetwork, str], ...]:
    now = time.monotonic()
    cached = _rdap_bootstrap_cache.get(version)
    if cached and cached[0] > now:
        return cached[1]

    async with _rdap_bootstrap_lock:
        cached = _rdap_bootstrap_cache.get(version)
        if cached and cached[0] > time.monotonic():
            return cached[1]

        url = _RDAP_BOOTSTRAP_URLS[version]
        payload = await _fetch_json(url, timeout_seconds)
        services: list[tuple[ipaddress._BaseNetwork, str]] = []
        for prefixes, urls in payload.get("services", []):
            if not isinstance(prefixes, list) or not isinstance(urls, list):
                continue
            base_url = _choose_rdap_base_url(urls)
            if not base_url:
                continue
            for prefix in prefixes:
                if not isinstance(prefix, str):
                    continue
                try:
                    services.append((ipaddress.ip_network(prefix, strict=False), base_url))
                except ValueError:
                    continue

        services.sort(key=lambda item: item[0].prefixlen, reverse=True)
        frozen = tuple(services)
        _rdap_bootstrap_cache[version] = (
            time.monotonic() + _RDAP_CACHE_TTL_SECONDS,
            frozen,
        )
        return frozen


def select_rdap_service_url(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    services: tuple[tuple[ipaddress._BaseNetwork, str], ...],
) -> str | None:
    best_match: tuple[int, str] | None = None
    for network, base_url in services:
        if network.version != address.version or address not in network:
            continue
        if best_match is None or network.prefixlen > best_match[0]:
            best_match = (network.prefixlen, base_url)
    return best_match[1] if best_match else None


def summarize_rdap_payload(
    payload: dict[str, object],
    *,
    registry: str,
    query_url: str,
) -> dict[str, object]:
    return {
        "registry": registry,
        "query_url": query_url,
        "handle": payload.get("handle"),
        "name": payload.get("name"),
        "type": payload.get("type"),
        "ip_version": payload.get("ipVersion"),
        "start_address": payload.get("startAddress"),
        "end_address": payload.get("endAddress"),
        "cidrs": _extract_rdap_cidrs(payload),
        "parent_handle": payload.get("parentHandle"),
        "country": payload.get("country"),
        "status": payload.get("status") or [],
        "port43": payload.get("port43"),
        "origin_asns": _extract_origin_asns(payload),
        "entities": _summarize_rdap_entities(payload.get("entities", [])),
        "events": _summarize_events(payload.get("events", [])),
        "remarks": _summarize_messages(payload.get("remarks", [])),
        "notices": _summarize_messages(payload.get("notices", [])),
        "links": _extract_links(payload.get("links", [])),
    }


def infer_provider_hints_from_rdap(rdap: dict[str, object] | None) -> list[dict[str, object]]:
    if not rdap or rdap.get("error"):
        return []

    evidence_parts = [
        str(rdap.get("name") or ""),
        str(rdap.get("handle") or ""),
    ]
    for entity in rdap.get("entities", []):
        if not isinstance(entity, dict):
            continue
        evidence_parts.extend(
            [
                str(entity.get("name") or ""),
                str(entity.get("organization") or ""),
                str(entity.get("email") or ""),
            ]
        )

    haystack = " ".join(part for part in evidence_parts if part).lower()
    hints = []
    for provider, keywords in _PROVIDER_HINT_KEYWORDS.items():
        matched_terms = sorted({keyword for keyword in keywords if keyword in haystack})
        if not matched_terms:
            continue
        hints.append(
            {
                "provider": provider,
                "display_name": _display_name(provider),
                "source": "rdap",
                "matched_terms": matched_terms,
            }
        )
    return hints


async def _match_cloud_providers(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    providers: list[str],
    timeout_seconds: int,
) -> dict[str, object]:
    feeds = await asyncio.gather(
        *[_load_provider_feed(provider, timeout_seconds) for provider in providers],
        return_exceptions=True,
    )
    provider_results = []
    warnings = []
    matched_providers = []
    for provider, feed in zip(providers, feeds, strict=False):
        if isinstance(feed, Exception):
            message = f"{provider} feed error: {feed}"
            warnings.append(message)
            provider_results.append(
                {
                    "provider": provider,
                    "display_name": _display_name(provider),
                    "documentation_url": None,
                    "matched": False,
                    "match_count": 0,
                    "sources": [],
                    "matches": [],
                    "warnings": [str(feed)],
                }
            )
            continue

        provider_result = match_provider_feed(address, feed)
        if provider_result["matched"]:
            matched_providers.append(provider)
        provider_results.append(provider_result)

    return {
        "matched": bool(matched_providers),
        "matched_providers": matched_providers,
        "providers_checked": providers,
        "providers": provider_results,
        "organization_hints": [],
        "warnings": warnings,
    }


def match_provider_feed(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    feed: ProviderFeed,
) -> dict[str, object]:
    matches: list[dict[str, object]] = []
    seen = set()
    for entry in feed.entries:
        if entry.network.version != address.version or address not in entry.network:
            continue
        match = {
            "cidr": str(entry.network),
            "prefix_length": entry.network.prefixlen,
            **entry.metadata,
        }
        signature = json.dumps(match, sort_keys=True, default=str)
        if signature in seen:
            continue
        seen.add(signature)
        matches.append(match)

    matches.sort(
        key=lambda item: (
            -int(item.get("prefix_length", 0)),
            str(item.get("cidr", "")),
            str(item.get("source", "")),
        )
    )
    total_matches = len(matches)
    warnings = list(feed.warnings)
    if len(matches) > 10:
        warnings.append(f"Showing 10 of {len(matches)} matching ranges for {feed.display_name}.")
        matches = matches[:10]

    return {
        "provider": feed.provider,
        "display_name": feed.display_name,
        "documentation_url": feed.documentation_url,
        "matched": bool(matches),
        "match_count": total_matches,
        "sources": [_serialize_feed_source(source) for source in feed.sources],
        "matches": matches,
        "warnings": warnings,
    }


async def _load_provider_feed(provider: str, timeout_seconds: int) -> ProviderFeed:
    now = time.monotonic()
    cached = _provider_cache.get(provider)
    if cached and cached[0] > now:
        return cached[1]

    async with _provider_cache_lock:
        cached = _provider_cache.get(provider)
        if cached and cached[0] > time.monotonic():
            return cached[1]

        fetcher = {
            "aws": _load_aws_feed,
            "azure": _load_azure_feed,
            "gcp": _load_gcp_feed,
            "oci": _load_oci_feed,
            "cloudflare": _load_cloudflare_feed,
            "digitalocean": _load_digitalocean_feed,
        }.get(provider)
        if fetcher is None:
            raise FeedFetchError(f"Provider {provider!r} is not implemented.")

        feed = await fetcher(timeout_seconds)
        _provider_cache[provider] = (time.monotonic() + _PROVIDER_CACHE_TTL_SECONDS, feed)
        return feed


async def _load_aws_feed(timeout_seconds: int) -> ProviderFeed:
    payload = await _fetch_json(_AWS_URL, timeout_seconds)
    entries: list[CloudRangeEntry] = []
    warnings: list[str] = []

    for item in payload.get("prefixes", []):
        _append_network_entry(
            entries,
            warnings,
            item.get("ip_prefix"),
            {
                "source": "ip-ranges.json",
                "service": item.get("service"),
                "region": item.get("region"),
                "network_border_group": item.get("network_border_group"),
            },
        )
    for item in payload.get("ipv6_prefixes", []):
        _append_network_entry(
            entries,
            warnings,
            item.get("ipv6_prefix"),
            {
                "source": "ip-ranges.json",
                "service": item.get("service"),
                "region": item.get("region"),
                "network_border_group": item.get("network_border_group"),
            },
        )

    return ProviderFeed(
        provider="aws",
        display_name="Amazon Web Services",
        documentation_url=_AWS_DOCS_URL,
        sources=(
            FeedSource(
                name="ip-ranges.json",
                url=_AWS_URL,
                published=payload.get("createDate"),
                metadata={"sync_token": payload.get("syncToken")},
            ),
        ),
        entries=tuple(entries),
        warnings=tuple(warnings),
    )


async def _load_azure_feed(timeout_seconds: int) -> ProviderFeed:
    page_html = await _fetch_text(_AZURE_DETAILS_URL, timeout_seconds)
    download_url = extract_azure_download_url(page_html)
    if not download_url:
        raise FeedFetchError("Could not resolve the current Azure service tags JSON download URL.")

    payload = await _fetch_json(download_url, timeout_seconds)
    entries: list[CloudRangeEntry] = []
    warnings: list[str] = []
    for item in payload.get("values", []):
        properties = item.get("properties", {})
        for prefix in properties.get("addressPrefixes", []):
            _append_network_entry(
                entries,
                warnings,
                prefix,
                {
                    "source": download_url.rsplit("/", 1)[-1],
                    "service_tag": item.get("name"),
                    "service": properties.get("systemService") or item.get("id"),
                    "region": properties.get("region") or None,
                    "platform": properties.get("platform"),
                    "network_features": properties.get("networkFeatures") or [],
                },
            )

    source_name = download_url.rsplit("/", 1)[-1]
    return ProviderFeed(
        provider="azure",
        display_name="Microsoft Azure",
        documentation_url=_AZURE_DOCS_URL,
        sources=(
            FeedSource(
                name=source_name,
                url=download_url,
                published=_azure_date_from_filename(source_name),
                metadata={
                    "cloud": payload.get("cloud"),
                    "change_number": payload.get("changeNumber"),
                },
            ),
        ),
        entries=tuple(entries),
        warnings=tuple(warnings),
    )


async def _load_gcp_feed(timeout_seconds: int) -> ProviderFeed:
    cloud_payload, goog_payload = await asyncio.gather(
        _fetch_json(_GCP_CLOUD_URL, timeout_seconds),
        _fetch_json(_GCP_GOOG_URL, timeout_seconds),
    )
    entries: list[CloudRangeEntry] = []
    warnings: list[str] = []

    _append_google_entries(
        entries=entries,
        warnings=warnings,
        payload=cloud_payload,
        source="cloud.json",
        cloud_platform=True,
    )
    _append_google_entries(
        entries=entries,
        warnings=warnings,
        payload=goog_payload,
        source="goog.json",
        cloud_platform=False,
    )
    return ProviderFeed(
        provider="gcp",
        display_name="Google",
        documentation_url=_GCP_DOCS_URL,
        sources=(
            FeedSource(
                name="cloud.json",
                url=_GCP_CLOUD_URL,
                published=cloud_payload.get("creationTime"),
                metadata={"sync_token": cloud_payload.get("syncToken")},
            ),
            FeedSource(
                name="goog.json",
                url=_GCP_GOOG_URL,
                published=goog_payload.get("creationTime"),
                metadata={"sync_token": goog_payload.get("syncToken")},
            ),
        ),
        entries=tuple(entries),
        warnings=tuple(warnings),
    )


async def _load_oci_feed(timeout_seconds: int) -> ProviderFeed:
    payload = await _fetch_json(_OCI_URL, timeout_seconds)
    entries: list[CloudRangeEntry] = []
    warnings: list[str] = []

    for region in payload.get("regions", []):
        region_name = region.get("region")
        for item in region.get("cidrs", []):
            _append_network_entry(
                entries,
                warnings,
                item.get("cidr"),
                {
                    "source": "public_ip_ranges.json",
                    "region": region_name,
                    "tags": item.get("tags") or [],
                },
            )
    return ProviderFeed(
        provider="oci",
        display_name="Oracle Cloud Infrastructure",
        documentation_url=_OCI_DOCS_URL,
        sources=(
            FeedSource(
                name="public_ip_ranges.json",
                url=_OCI_URL,
                published=payload.get("last_updated_timestamp"),
            ),
        ),
        entries=tuple(entries),
        warnings=tuple(warnings),
    )


async def _load_cloudflare_feed(timeout_seconds: int) -> ProviderFeed:
    payload = await _fetch_json(_CLOUDFLARE_URL, timeout_seconds)
    result = payload.get("result", payload)
    entries: list[CloudRangeEntry] = []
    warnings: list[str] = []

    for prefix in result.get("ipv4_cidrs", []):
        _append_network_entry(
            entries,
            warnings,
            prefix,
            {"source": "ips", "feed": "ipv4_cidrs"},
        )
    for prefix in result.get("ipv6_cidrs", []):
        _append_network_entry(
            entries,
            warnings,
            prefix,
            {"source": "ips", "feed": "ipv6_cidrs"},
        )

    return ProviderFeed(
        provider="cloudflare",
        display_name="Cloudflare",
        documentation_url=_CLOUDFLARE_DOCS_URL,
        sources=(
            FeedSource(
                name="ips",
                url=_CLOUDFLARE_URL,
                metadata={"etag": result.get("etag")},
            ),
        ),
        entries=tuple(entries),
        warnings=tuple(warnings),
    )


async def _load_digitalocean_feed(timeout_seconds: int) -> ProviderFeed:
    text = await _fetch_text(_DIGITALOCEAN_URL, timeout_seconds)
    entries: list[CloudRangeEntry] = []
    warnings: list[str] = []

    for row in csv.reader(text.splitlines()):
        if not row:
            continue
        cidr = row[0].strip()
        if not cidr or cidr.lower() == "cidr":
            continue
        _append_network_entry(
            entries,
            warnings,
            cidr,
            {
                "source": "google.csv",
                "country_code": _row_value(row, 1),
                "subdivision_code": _row_value(row, 2),
                "city": _row_value(row, 3),
                "postal_code": _row_value(row, 4),
            },
        )
    return ProviderFeed(
        provider="digitalocean",
        display_name="DigitalOcean",
        documentation_url=_DIGITALOCEAN_DOCS_URL,
        sources=(FeedSource(name="google.csv", url=_DIGITALOCEAN_URL),),
        entries=tuple(entries),
        warnings=tuple(warnings),
    )


def _append_google_entries(
    *,
    entries: list[CloudRangeEntry],
    warnings: list[str],
    payload: dict[str, object],
    source: str,
    cloud_platform: bool,
) -> None:
    for item in payload.get("prefixes", []):
        prefix = item.get("ipv4Prefix") or item.get("ipv6Prefix")
        _append_network_entry(
            entries,
            warnings,
            prefix,
            {
                "source": source,
                "service": item.get("service") or ("Google Cloud" if cloud_platform else "Google"),
                "scope": item.get("scope"),
                "cloud_platform": cloud_platform,
            },
        )


def _append_network_entry(
    entries: list[CloudRangeEntry],
    warnings: list[str],
    cidr: object,
    metadata: dict[str, object],
) -> None:
    if not isinstance(cidr, str) or not cidr.strip():
        return
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        warnings.append(f"Skipped invalid CIDR {cidr!r}.")
        return
    entries.append(CloudRangeEntry(network=network, metadata=_drop_empty(metadata)))


def _extract_rdap_cidrs(payload: dict[str, object]) -> list[str]:
    cidrs = []
    for item in payload.get("cidr0_cidrs", []):
        prefix = item.get("v4prefix") or item.get("v6prefix")
        length = item.get("length")
        if prefix is None or length is None:
            continue
        cidrs.append(f"{prefix}/{length}")

    if cidrs:
        return cidrs

    try:
        start = ipaddress.ip_address(str(payload.get("startAddress")))
        end = ipaddress.ip_address(str(payload.get("endAddress")))
    except ValueError:
        return []
    return [str(network) for network in ipaddress.summarize_address_range(start, end)]


def _extract_origin_asns(payload: dict[str, object]) -> list[int]:
    origin_asns = []
    for key, value in payload.items():
        if "originautnum" not in key.lower():
            continue
        if isinstance(value, list):
            for item in value:
                try:
                    origin_asns.append(int(item))
                except (TypeError, ValueError):
                    continue
    return sorted(set(origin_asns))


def _summarize_rdap_entities(entities: object) -> list[dict[str, object]]:
    summaries: list[dict[str, object]] = []
    seen_handles: set[str] = set()

    def walk(entity: object) -> None:
        if not isinstance(entity, dict):
            return
        handle = str(entity.get("handle") or "")
        if handle and handle in seen_handles:
            return
        if handle:
            seen_handles.add(handle)
        summaries.append(_summarize_entity(entity))
        for nested in entity.get("entities", []):
            walk(nested)

    if isinstance(entities, list):
        for entity in entities:
            walk(entity)
    return summaries[:10]


def _summarize_entity(entity: dict[str, object]) -> dict[str, object]:
    vcard = _parse_vcard(entity.get("vcardArray"))
    return _drop_empty(
        {
            "handle": entity.get("handle"),
            "roles": entity.get("roles") or [],
            "name": vcard.get("name"),
            "organization": vcard.get("organization"),
            "email": vcard.get("email"),
            "phone": vcard.get("phone"),
            "address": vcard.get("address"),
            "events": _summarize_events(entity.get("events", [])),
            "remarks": _summarize_messages(entity.get("remarks", [])),
        }
    )


def _parse_vcard(vcard_array: object) -> dict[str, str]:
    if not isinstance(vcard_array, list) or len(vcard_array) != 2 or not isinstance(
        vcard_array[1], list
    ):
        return {}

    parsed: dict[str, str] = {}
    for field in vcard_array[1]:
        if not isinstance(field, list) or len(field) < 4:
            continue
        key = str(field[0]).lower()
        params = field[1] if isinstance(field[1], dict) else {}
        value = field[3]
        if key == "fn" and isinstance(value, str):
            parsed["name"] = value
        elif key == "org":
            if isinstance(value, list):
                parsed["organization"] = ", ".join(str(item) for item in value if item)
            elif isinstance(value, str):
                parsed["organization"] = value
        elif key == "email" and isinstance(value, str):
            parsed["email"] = value
        elif key == "tel" and isinstance(value, str):
            parsed["phone"] = value
        elif key == "adr":
            label = params.get("label")
            if isinstance(label, str):
                parsed["address"] = _clip(label, 200)
    return parsed


def _summarize_events(events: object) -> list[dict[str, object]]:
    if not isinstance(events, list):
        return []
    summarized = []
    for event in events[:10]:
        if not isinstance(event, dict):
            continue
        summarized.append(
            _drop_empty(
                {
                    "action": event.get("eventAction"),
                    "date": event.get("eventDate"),
                }
            )
        )
    return summarized


def _summarize_messages(messages: object) -> list[dict[str, object]]:
    if not isinstance(messages, list):
        return []
    summarized = []
    for message in messages[:10]:
        if not isinstance(message, dict):
            continue
        description = message.get("description")
        if isinstance(description, list):
            text = " ".join(str(item).strip() for item in description if str(item).strip())
        else:
            text = str(description or "").strip()
        summarized.append(
            _drop_empty(
                {
                    "title": message.get("title"),
                    "description": _clip(text, 300) if text else None,
                }
            )
        )
    return summarized


def _extract_links(links: object) -> list[str]:
    if not isinstance(links, list):
        return []
    values = []
    for link in links:
        if not isinstance(link, dict):
            continue
        href = link.get("href")
        if isinstance(href, str) and href not in values:
            values.append(href)
    return values[:10]


async def _fetch_json(url: str, timeout_seconds: int) -> dict[str, object]:
    text = await _fetch_text(url, timeout_seconds)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FeedFetchError(f"Invalid JSON from {url}: {exc}") from exc
    if not isinstance(data, dict):
        raise FeedFetchError(f"Expected a JSON object from {url}.")
    return data


async def _fetch_text(url: str, timeout_seconds: int) -> str:
    try:
        return await asyncio.to_thread(_download_text, url, timeout_seconds)
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        raise FeedFetchError(f"Unable to fetch {url}: {exc}") from exc


def _download_text(url: str, timeout_seconds: int) -> str:
    request = urllib.request.Request(url, headers=_HTTP_HEADERS)
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        raw = response.read()
        charset = response.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, errors="replace")


def _validate_ip(
    ip: str,
    settings: Settings,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    candidate = ip.strip()
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ToolInputError(f"Invalid IP address: {ip!r}") from exc

    if settings.allowed_targets and not _ip_in_allowlist(address, settings.allowed_targets):
        raise ToolInputError(
            f"IP {candidate!r} is outside LAB_ALLOWED_TARGETS: "
            f"{', '.join(settings.allowed_targets)}"
        )
    return address


def _ip_in_allowlist(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allowlist: tuple[str, ...],
) -> bool:
    for entry in allowlist:
        if entry == str(address):
            return True
        try:
            if address in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def _choose_rdap_base_url(urls: list[object]) -> str | None:
    https_urls = [url for url in urls if isinstance(url, str) and url.startswith("https://")]
    if https_urls:
        return https_urls[0]
    for url in urls:
        if isinstance(url, str):
            return url
    return None


def _registry_name(base_url: str) -> str:
    host = urllib.request.urlparse(base_url).netloc.lower()
    if "arin" in host:
        return "arin"
    if "ripe" in host:
        return "ripe"
    if "apnic" in host:
        return "apnic"
    if "lacnic" in host:
        return "lacnic"
    if "afrinic" in host:
        return "afrinic"
    return host or "unknown"


def _display_name(provider: str) -> str:
    return {
        "aws": "Amazon Web Services",
        "azure": "Microsoft Azure",
        "gcp": "Google",
        "oci": "Oracle Cloud Infrastructure",
        "cloudflare": "Cloudflare",
        "digitalocean": "DigitalOcean",
    }.get(provider, provider)


def _serialize_feed_source(source: FeedSource) -> dict[str, object]:
    return _drop_empty(
        {
            "name": source.name,
            "url": source.url,
            "published": source.published,
            "metadata": source.metadata or None,
        }
    )


def _azure_date_from_filename(filename: str) -> str | None:
    match = re.search(r"([0-9]{8})", filename)
    if not match:
        return None
    value = match.group(1)
    return f"{value[:4]}-{value[4:6]}-{value[6:]}"


def _row_value(row: list[str], index: int) -> str | None:
    if len(row) <= index:
        return None
    value = row[index].strip()
    return value or None


def _dedupe_preserve_order(values: list[str]) -> list[str]:
    seen = set()
    result = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _drop_empty(payload: dict[str, object]) -> dict[str, object]:
    return {
        key: value
        for key, value in payload.items()
        if value is not None and value != "" and value != [] and value != {}
    }


def _clip(value: str, limit: int) -> str:
    cleaned = value.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."
