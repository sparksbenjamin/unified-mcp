from __future__ import annotations

from typing import Any

from unified_mcp.config import Settings
from unified_mcp.runtime.commands import run_command
from unified_mcp.runtime.ipinfo import lookup_ip_info
from unified_mcp.runtime.recon import (
    build_masscan_command,
    build_naabu_command,
    build_nmap_command,
    clean_masscan_result,
    clean_naabu_result,
    clean_nmap_result,
    run_full_port_scan,
)


def register(mcp: Any, settings: Settings) -> None:
    @mcp.tool()
    async def ip_info(
        ip: str,
        providers: list[str] | None = None,
        include_rdap: bool = True,
        include_ptr: bool = True,
        request_timeout_seconds: int = 10,
    ) -> dict[str, object]:
        """Return IP traits, PTR/RDAP enrichment, and cloud provider range matches."""
        return await lookup_ip_info(
            settings=settings,
            ip=ip,
            providers=providers,
            include_rdap=include_rdap,
            include_ptr=include_ptr,
            request_timeout_seconds=request_timeout_seconds,
        )

    @mcp.tool()
    async def port_scan(
        host: str,
        masscan_rate: int = 5000,
        naabu_rate: int = 5000,
        timeout_seconds: int | None = None,
        probe_http: bool = True,
        http_probe_timeout_seconds: int = 5,
    ) -> dict[str, object]:
        """Run full TCP discovery, Nmap fingerprinting, and compact HTTP header probes."""
        return await run_full_port_scan(
            settings=settings,
            host=host,
            masscan_rate=masscan_rate,
            naabu_rate=naabu_rate,
            timeout_seconds=timeout_seconds,
            probe_http=probe_http,
            http_probe_timeout_seconds=http_probe_timeout_seconds,
        )

    @mcp.tool()
    async def nmap_scan(
        targets: list[str],
        ports: str = "top-1000",
        profile: str = "quick",
        timeout_seconds: int | None = None,
    ) -> dict[str, object]:
        """Run an Nmap profile and return parsed host/port JSON."""
        command = build_nmap_command(targets=targets, ports=ports, profile=profile, settings=settings)
        result = await run_command(
            settings=settings,
            tool_name="nmap_scan",
            command=command,
            timeout_seconds=timeout_seconds,
        )
        return clean_nmap_result(result)

    @mcp.tool()
    async def masscan_scan(
        targets: list[str],
        ports: str,
        rate: int = 1000,
        timeout_seconds: int | None = None,
    ) -> dict[str, object]:
        """Run Masscan and return open port findings as compact JSON."""
        command = build_masscan_command(targets=targets, ports=ports, rate=rate, settings=settings)
        result = await run_command(
            settings=settings,
            tool_name="masscan_scan",
            command=command,
            timeout_seconds=timeout_seconds,
        )
        return clean_masscan_result(result)

    @mcp.tool()
    async def naabu_scan(
        targets: list[str],
        ports: str = "top-1000",
        rate: int = 1000,
        timeout_seconds: int | None = None,
    ) -> dict[str, object]:
        """Run Naabu and return discovered host/port pairs as compact JSON."""
        command = build_naabu_command(targets=targets, ports=ports, rate=rate, settings=settings)
        result = await run_command(
            settings=settings,
            tool_name="naabu_scan",
            command=command,
            timeout_seconds=timeout_seconds,
        )
        return clean_naabu_result(result)
