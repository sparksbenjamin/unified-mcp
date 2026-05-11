from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import ssl
import xml.etree.ElementTree as ET
from shutil import which
from urllib.parse import quote

from unified_mcp.config import Settings
from unified_mcp.runtime.commands import ToolInputError, require_binary, run_command

_PORTS = re.compile(r"^[0-9,TU:-]+$")
_HOST = re.compile(r"^[a-zA-Z0-9_.:/-]+$")
_FULL_TCP_PORTS = "1-65535"
_COMMON_HTTP_PORTS = {
    80,
    81,
    3000,
    5000,
    5601,
    5985,
    7001,
    8000,
    8008,
    8080,
    8081,
    8088,
    8090,
    8181,
    8888,
    9000,
}
_COMMON_HTTPS_PORTS = {
    443,
    4443,
    5986,
    6443,
    7443,
    8009,
    8443,
    8834,
    9443,
    10443,
}


def _validate_targets(targets: list[str], settings: Settings) -> list[str]:
    if not targets:
        raise ToolInputError("At least one target is required.")
    normalized = []
    for target in targets:
        target = target.strip()
        if not target or not _HOST.match(target):
            raise ToolInputError(f"Invalid target: {target!r}")
        normalized.append(target)

    if settings.allowed_targets:
        for target in normalized:
            if not _target_in_allowlist(target, settings.allowed_targets):
                raise ToolInputError(
                    f"Target {target!r} is outside LAB_ALLOWED_TARGETS: "
                    f"{', '.join(settings.allowed_targets)}"
                )
    return normalized


def _target_in_allowlist(target: str, allowlist: tuple[str, ...]) -> bool:
    if target in allowlist:
        return True
    try:
        target_ip = ipaddress.ip_address(target.split("/")[0])
    except ValueError:
        return any(target.endswith(entry.lstrip("*")) for entry in allowlist if entry.startswith("*"))
    for entry in allowlist:
        try:
            if target_ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def _validate_ports(ports: str) -> str:
    if ports == "top-1000":
        return ports
    if not ports or not _PORTS.match(ports):
        raise ToolInputError("Ports must be 'top-1000' or an Nmap-style port expression.")
    return ports


def build_nmap_command(
    *,
    targets: list[str],
    ports: str,
    profile: str,
    settings: Settings,
) -> list[str]:
    require_binary("nmap")
    targets = _validate_targets(targets, settings)
    ports = _validate_ports(ports)
    profile = profile.lower().strip()

    profiles = {
        "ping": ["-sn"],
        "quick": ["-T3", "--top-ports", "1000"] if ports == "top-1000" else ["-T3", "-p", ports],
        "service": ["-T3", "-sV", "--top-ports", "1000"]
        if ports == "top-1000"
        else ["-T3", "-sV", "-p", ports],
        "fingerprint": ["-T3", "-Pn", "-sV", "--version-all", "-sC", "-O", "--osscan-guess"]
        + (["--top-ports", "1000"] if ports == "top-1000" else ["-p", ports]),
    }
    if profile not in profiles:
        raise ToolInputError(
            f"Unknown Nmap profile {profile!r}; use ping, quick, service, or fingerprint."
        )
    return ["nmap", *profiles[profile], "-oX", "-", *targets]


def build_nmap_fingerprint_command(
    *,
    target: str,
    ports: list[int],
    settings: Settings,
) -> list[str]:
    require_binary("nmap")
    target = _validate_single_host(target, settings)
    ports = _validate_port_numbers(ports)
    return [
        "nmap",
        "-T3",
        "-Pn",
        "-sV",
        "--version-all",
        "-sC",
        "-O",
        "--osscan-guess",
        "-p",
        ",".join(str(port) for port in ports),
        "-oX",
        "-",
        target,
    ]


def build_masscan_command(
    *,
    targets: list[str],
    ports: str,
    rate: int,
    settings: Settings,
) -> list[str]:
    require_binary("masscan")
    targets = _validate_targets(targets, settings)
    ports = _validate_ports(ports)
    if ports == "top-1000":
        raise ToolInputError("Masscan requires an explicit port expression, not 'top-1000'.")
    rate = max(1, min(int(rate), 100000))
    return [
        "masscan",
        *targets,
        "-p",
        ports,
        "--rate",
        str(rate),
        "--open-only",
        "--output-format",
        "json",
        "--output-filename",
        "-",
    ]


def build_naabu_command(
    *,
    targets: list[str],
    ports: str,
    rate: int,
    settings: Settings,
) -> list[str]:
    if which("naabu") is None:
        raise ToolInputError("Required binary is not available in this container: naabu")
    targets = _validate_targets(targets, settings)
    ports = _validate_ports(ports)
    rate = max(1, min(int(rate), 100000))
    command = ["naabu", "-json", "-silent", "-rate", str(rate)]
    if ports != "top-1000":
        command.extend(["-p", ports])
    for target in targets:
        command.extend(["-host", target])
    return command


def clean_nmap_result(result: dict[str, object]) -> dict[str, object]:
    parsed = parse_nmap_xml(str(result["stdout"]))
    hosts = parsed["hosts"]

    return {
        "tool": "nmap",
        "exit_code": result["exit_code"],
        "timed_out": result["timed_out"],
        "duration_seconds": result["duration_seconds"],
        "host_count": len(hosts),
        "open_port_count": sum(
            1 for host in hosts for port in host["ports"] if port.get("state") == "open"
        ),
        "hosts": hosts,
        "parse_error": parsed["parse_error"],
        "stderr_summary": _summarize_text(str(result["stderr"])),
        "raw_log_path": result["log"]["raw_log_path"],
    }


async def run_full_port_scan(
    *,
    settings: Settings,
    host: str,
    masscan_rate: int,
    naabu_rate: int,
    timeout_seconds: int | None,
    probe_http: bool,
    http_probe_timeout_seconds: int,
) -> dict[str, object]:
    target = _validate_single_host(host, settings)
    masscan_command = build_masscan_command(
        targets=[target],
        ports=_FULL_TCP_PORTS,
        rate=masscan_rate,
        settings=settings,
    )
    naabu_command = build_naabu_command(
        targets=[target],
        ports=_FULL_TCP_PORTS,
        rate=naabu_rate,
        settings=settings,
    )

    masscan_raw, naabu_raw = await asyncio.gather(
        run_command(
            settings=settings,
            tool_name="port_scan_masscan",
            command=masscan_command,
            timeout_seconds=timeout_seconds,
        ),
        run_command(
            settings=settings,
            tool_name="port_scan_naabu",
            command=naabu_command,
            timeout_seconds=timeout_seconds,
        ),
    )
    masscan = clean_masscan_result(masscan_raw)
    naabu = clean_naabu_result(naabu_raw)

    ports_by_number = _merge_discovery_ports(masscan=masscan, naabu=naabu)
    nmap: dict[str, object] | None = None
    nmap_raw_log_path = None
    warnings = []

    if ports_by_number:
        nmap_command = build_nmap_fingerprint_command(
            target=target,
            ports=sorted(ports_by_number),
            settings=settings,
        )
        nmap_raw = await run_command(
            settings=settings,
            tool_name="port_scan_nmap",
            command=nmap_command,
            timeout_seconds=timeout_seconds,
        )
        nmap = clean_nmap_result(nmap_raw)
        nmap_raw_log_path = nmap["raw_log_path"]
        _merge_nmap_ports(ports_by_number=ports_by_number, nmap=nmap)
    else:
        warnings.append("No open TCP ports were discovered by Masscan or Naabu; Nmap was skipped.")

    if probe_http and ports_by_number:
        await _add_http_probe_results(
            target=target,
            ports_by_number=ports_by_number,
            timeout_seconds=http_probe_timeout_seconds,
        )

    return {
        "tool": "port_scan",
        "target": target,
        "scan_scope": {"protocol": "tcp", "ports": _FULL_TCP_PORTS},
        "summary": {
            "open_port_count": len(ports_by_number),
            "masscan_open_port_count": masscan["open_port_count"],
            "naabu_open_port_count": naabu["open_port_count"],
            "nmap_open_port_count": nmap["open_port_count"] if nmap else 0,
            "http_probe_count": sum(1 for port in ports_by_number.values() if port.get("http")),
        },
        "ports": [ports_by_number[port] for port in sorted(ports_by_number)],
        "host": _host_summary(nmap) if nmap else {"addresses": [target], "hostnames": [], "os": []},
        "logs": {
            "masscan": masscan["raw_log_path"],
            "naabu": naabu["raw_log_path"],
            "nmap": nmap_raw_log_path,
        },
        "warnings": warnings + _scan_warnings(masscan=masscan, naabu=naabu, nmap=nmap),
    }


def parse_nmap_xml(stdout: str) -> dict[str, object]:
    hosts: list[dict[str, object]] = []
    parse_error = None
    try:
        root = ET.fromstring(stdout)
        for host in root.findall("host"):
            addresses = [
                address.attrib.get("addr")
                for address in host.findall("address")
                if address.attrib.get("addr")
            ]
            hostnames = [
                hostname.attrib.get("name")
                for hostname in host.findall("./hostnames/hostname")
                if hostname.attrib.get("name")
            ]
            ports = [_parse_nmap_port(port) for port in host.findall("./ports/port")]
            os_matches = []
            for osmatch in host.findall("./os/osmatch"):
                os_matches.append(
                    {
                        "name": osmatch.attrib.get("name"),
                        "accuracy": _safe_int(osmatch.attrib.get("accuracy")),
                    }
                )
            hosts.append(
                {
                    "addresses": addresses,
                    "hostnames": hostnames,
                    "os": os_matches[:5],
                    "ports": ports,
                }
            )
    except ET.ParseError as exc:
        parse_error = str(exc)
    return {"hosts": hosts, "parse_error": parse_error}


def _parse_nmap_port(port: ET.Element) -> dict[str, object]:
    state = port.find("state")
    service = port.find("service")
    scripts = []
    for script in port.findall("script"):
        scripts.append(
            {
                "id": script.attrib.get("id"),
                "output": _clip(script.attrib.get("output", ""), 500),
            }
        )

    service_payload: dict[str, object] = {}
    if service is not None:
        service_payload = {
            "name": service.attrib.get("name"),
            "tunnel": service.attrib.get("tunnel"),
            "product": service.attrib.get("product"),
            "version": service.attrib.get("version"),
            "extrainfo": service.attrib.get("extrainfo"),
            "hostname": service.attrib.get("hostname"),
            "ostype": service.attrib.get("ostype"),
            "devicetype": service.attrib.get("devicetype"),
            "method": service.attrib.get("method"),
            "confidence": _safe_int(service.attrib.get("conf")),
            "cpe": [cpe.text for cpe in service.findall("cpe") if cpe.text],
        }
        service_fp = service.attrib.get("servicefp")
        if service_fp:
            service_payload["fingerprint_preview"] = _clip(service_fp, 300)

    return {
        "port": int(port.attrib.get("portid", "0")),
        "protocol": port.attrib.get("protocol", "tcp"),
        "state": state.attrib.get("state") if state is not None else "unknown",
        "reason": state.attrib.get("reason") if state is not None else None,
        "service": _drop_empty(service_payload),
        "scripts": scripts[:10],
    }


def _validate_single_host(host: str, settings: Settings) -> str:
    validated = _validate_targets([host], settings)
    target = validated[0]
    if "/" in target:
        raise ToolInputError("port_scan accepts a single host, not a CIDR range.")
    return target


def _validate_port_numbers(ports: list[int]) -> list[int]:
    normalized = sorted({int(port) for port in ports})
    if not normalized:
        raise ToolInputError("At least one port is required.")
    invalid = [port for port in normalized if port < 1 or port > 65535]
    if invalid:
        raise ToolInputError(f"Invalid TCP port numbers: {invalid[:5]}")
    return normalized


def _merge_discovery_ports(
    *,
    masscan: dict[str, object],
    naabu: dict[str, object],
) -> dict[int, dict[str, object]]:
    ports: dict[int, dict[str, object]] = {}
    for finding in masscan.get("findings", []):
        if not isinstance(finding, dict):
            continue
        port = _safe_int(finding.get("port"))
        if not port:
            continue
        ports.setdefault(port, _base_port(port))["discovered_by"].append("masscan")

    for finding in naabu.get("findings", []):
        if not isinstance(finding, dict):
            continue
        port = _safe_int(finding.get("port"))
        if not port:
            continue
        ports.setdefault(port, _base_port(port))["discovered_by"].append("naabu")

    for payload in ports.values():
        payload["discovered_by"] = sorted(set(payload["discovered_by"]))
    return ports


def _merge_nmap_ports(
    *,
    ports_by_number: dict[int, dict[str, object]],
    nmap: dict[str, object],
) -> None:
    for host in nmap.get("hosts", []):
        if not isinstance(host, dict):
            continue
        for nmap_port in host.get("ports", []):
            if not isinstance(nmap_port, dict):
                continue
            port_number = _safe_int(nmap_port.get("port"))
            if not port_number:
                continue
            port_payload = ports_by_number.setdefault(port_number, _base_port(port_number))
            if nmap_port.get("state") == "open":
                port_payload["discovered_by"] = sorted(set([*port_payload["discovered_by"], "nmap"]))
            port_payload["state"] = nmap_port.get("state") or port_payload["state"]
            port_payload["reason"] = nmap_port.get("reason")
            port_payload["service"] = _drop_empty(nmap_port.get("service", {}))
            if nmap_port.get("scripts"):
                port_payload["nmap_scripts"] = nmap_port["scripts"]


async def _add_http_probe_results(
    *,
    target: str,
    ports_by_number: dict[int, dict[str, object]],
    timeout_seconds: int,
) -> None:
    probes = []
    for port_number, payload in ports_by_number.items():
        schemes = _candidate_http_schemes(port_number, payload.get("service", {}))
        for scheme in schemes:
            probes.append((port_number, scheme))

    if not probes:
        return

    results = await asyncio.gather(
        *[
            _probe_http_headers(
                host=target,
                port=port,
                scheme=scheme,
                timeout_seconds=timeout_seconds,
            )
            for port, scheme in probes
        ],
        return_exceptions=True,
    )

    for (port, _scheme), result in zip(probes, results, strict=False):
        if isinstance(result, Exception) or not result.get("ok"):
            continue
        ports_by_number[port]["http"] = result


async def _probe_http_headers(
    *,
    host: str,
    port: int,
    scheme: str,
    timeout_seconds: int,
) -> dict[str, object]:
    timeout_seconds = max(1, min(int(timeout_seconds), 30))
    ssl_context = None
    server_hostname = None
    if scheme == "https":
        ssl_context = ssl._create_unverified_context()
        server_hostname = None if _is_ip(host) else host

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host,
                port,
                ssl=ssl_context,
                server_hostname=server_hostname,
            ),
            timeout=timeout_seconds,
        )
        request = _http_request(host=host, port=port, method="HEAD")
        writer.write(request)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(32768), timeout=timeout_seconds)
        writer.close()
        await writer.wait_closed()
    except (OSError, TimeoutError, ssl.SSLError, ConnectionError):
        return {"ok": False, "scheme": scheme}

    parsed = _parse_http_response(raw)
    if not parsed["headers"] and parsed["status_code"] in {400, 405, 501}:
        parsed = await _probe_http_get(host=host, port=port, scheme=scheme, timeout_seconds=timeout_seconds)
    if not parsed["headers"]:
        return {"ok": False, "scheme": scheme}

    parsed.update(
        {
            "ok": True,
            "scheme": scheme,
            "url": f"{scheme}://{_host_for_url(host)}:{port}/",
        }
    )
    return parsed


async def _probe_http_get(
    *,
    host: str,
    port: int,
    scheme: str,
    timeout_seconds: int,
) -> dict[str, object]:
    ssl_context = ssl._create_unverified_context() if scheme == "https" else None
    server_hostname = None if ssl_context is None or _is_ip(host) else host
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host,
                port,
                ssl=ssl_context,
                server_hostname=server_hostname,
            ),
            timeout=timeout_seconds,
        )
        writer.write(_http_request(host=host, port=port, method="GET"))
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(32768), timeout=timeout_seconds)
        writer.close()
        await writer.wait_closed()
        return _parse_http_response(raw)
    except (OSError, TimeoutError, ssl.SSLError, ConnectionError):
        return {"status_code": None, "reason": None, "headers": {}}


def _http_request(*, host: str, port: int, method: str) -> bytes:
    host_header = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if ":" not in host_header:
        host_header = f"{host_header}:{port}"
    body_guard = "Range: bytes=0-0\r\n" if method == "GET" else ""
    return (
        f"{method} / HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        "User-Agent: unified-mcp-recon/0.1\r\n"
        "Accept: */*\r\n"
        f"{body_guard}"
        "Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")


def _parse_http_response(raw: bytes) -> dict[str, object]:
    text = raw.decode("iso-8859-1", errors="replace")
    header_text = text.split("\r\n\r\n", 1)[0]
    if not header_text:
        return {"status_code": None, "reason": None, "headers": {}}
    lines = header_text.splitlines()
    status_code = None
    reason = None
    if lines and lines[0].startswith("HTTP/"):
        parts = lines[0].split(" ", 2)
        if len(parts) >= 2:
            status_code = _safe_int(parts[1])
        if len(parts) >= 3:
            reason = _clip(parts[2], 120)

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = _clip(value.strip(), 300)
        if key and key not in headers:
            headers[key] = value
        if len(headers) >= 50:
            break

    return {"status_code": status_code, "reason": reason, "headers": headers}


def _candidate_http_schemes(port_number: int, service: object) -> list[str]:
    service_name = ""
    tunnel = ""
    if isinstance(service, dict):
        service_name = str(service.get("name") or "").lower()
        tunnel = str(service.get("tunnel") or "").lower()

    schemes: list[str] = []
    if "http" in service_name:
        if tunnel == "ssl" or service_name in {"https", "https-alt"}:
            schemes.append("https")
        else:
            schemes.append("http")
    if port_number in _COMMON_HTTPS_PORTS:
        schemes.append("https")
    if port_number in _COMMON_HTTP_PORTS:
        schemes.append("http")
    return list(dict.fromkeys(schemes))


def _host_summary(nmap: dict[str, object] | None) -> dict[str, object]:
    if not nmap:
        return {"addresses": [], "hostnames": [], "os": []}
    addresses = []
    hostnames = []
    os_matches = []
    for host in nmap.get("hosts", []):
        if not isinstance(host, dict):
            continue
        addresses.extend(host.get("addresses", []))
        hostnames.extend(host.get("hostnames", []))
        os_matches.extend(host.get("os", []))
    return {
        "addresses": sorted(set(addresses)),
        "hostnames": sorted(set(hostnames)),
        "os": os_matches[:5],
    }


def _scan_warnings(
    *,
    masscan: dict[str, object],
    naabu: dict[str, object],
    nmap: dict[str, object] | None,
) -> list[str]:
    warnings = []
    for scan in (masscan, naabu, nmap):
        if not scan:
            continue
        tool = scan["tool"]
        if scan.get("timed_out"):
            warnings.append(f"{tool} timed out; results may be incomplete.")
        if scan.get("exit_code") not in {0, None}:
            warnings.append(f"{tool} exited with code {scan.get('exit_code')}.")
        if scan.get("parse_error"):
            warnings.append(f"{tool} parse error: {scan.get('parse_error')}")
        if scan.get("parse_errors"):
            warnings.append(f"{tool} parse errors: {scan.get('parse_errors')}")
    return warnings


def _base_port(port: int) -> dict[str, object]:
    return {
        "port": port,
        "protocol": "tcp",
        "state": "open",
        "discovered_by": [],
        "service": {},
    }


def _safe_int(value: object) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _drop_empty(payload: object) -> dict[str, object]:
    if not isinstance(payload, dict):
        return {}
    return {
        key: value
        for key, value in payload.items()
        if value is not None and value != "" and value != [] and value != {}
    }


def _clip(value: str, limit: int) -> str:
    value = value.replace("\r", " ").replace("\n", " ").strip()
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _host_for_url(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return quote(host, safe="[]:.")


def clean_masscan_result(result: dict[str, object]) -> dict[str, object]:
    stdout = str(result["stdout"]).strip()
    findings: list[dict[str, object]] = []
    parse_error = None
    if stdout:
        try:
            payload = json.loads(stdout)
            for item in payload:
                ip = item.get("ip")
                for port in item.get("ports", []):
                    findings.append(
                        {
                            "ip": ip,
                            "port": port.get("port"),
                            "protocol": port.get("proto", "tcp"),
                            "status": port.get("status", "open"),
                        }
                    )
        except json.JSONDecodeError as exc:
            parse_error = str(exc)

    return {
        "tool": "masscan",
        "exit_code": result["exit_code"],
        "timed_out": result["timed_out"],
        "duration_seconds": result["duration_seconds"],
        "open_port_count": len(findings),
        "findings": findings,
        "parse_error": parse_error,
        "stderr_summary": _summarize_text(str(result["stderr"])),
        "raw_log_path": result["log"]["raw_log_path"],
    }


def clean_naabu_result(result: dict[str, object]) -> dict[str, object]:
    findings = []
    parse_errors = []
    for line in str(result["stdout"]).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            findings.append(
                {
                    "host": item.get("host") or item.get("ip"),
                    "ip": item.get("ip"),
                    "port": item.get("port"),
                    "protocol": item.get("protocol", "tcp"),
                }
            )
        except json.JSONDecodeError as exc:
            parse_errors.append(str(exc))

    return {
        "tool": "naabu",
        "exit_code": result["exit_code"],
        "timed_out": result["timed_out"],
        "duration_seconds": result["duration_seconds"],
        "open_port_count": len(findings),
        "findings": findings,
        "parse_errors": parse_errors[:3],
        "stderr_summary": _summarize_text(str(result["stderr"])),
        "raw_log_path": result["log"]["raw_log_path"],
    }


def _summarize_text(value: str, max_lines: int = 10) -> list[str]:
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    return lines[:max_lines]
