from unified_mcp.runtime.recon import _merge_discovery_ports, parse_nmap_xml


def test_merge_discovery_ports_deduplicates_scanner_evidence() -> None:
    merged = _merge_discovery_ports(
        masscan={
            "findings": [
                {"ip": "127.0.0.1", "port": 80, "protocol": "tcp"},
                {"ip": "127.0.0.1", "port": 443, "protocol": "tcp"},
            ]
        },
        naabu={
            "findings": [
                {"host": "127.0.0.1", "port": 80, "protocol": "tcp"},
                {"host": "127.0.0.1", "port": 8080, "protocol": "tcp"},
            ]
        },
    )

    assert sorted(merged) == [80, 443, 8080]
    assert merged[80]["discovered_by"] == ["masscan", "naabu"]
    assert merged[443]["discovered_by"] == ["masscan"]
    assert merged[8080]["discovered_by"] == ["naabu"]


def test_parse_nmap_xml_extracts_fingerprint_details() -> None:
    parsed = parse_nmap_xml(
        """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <address addr="127.0.0.1" addrtype="ipv4"/>
            <hostnames><hostname name="localhost"/></hostnames>
            <ports>
              <port protocol="tcp" portid="80">
                <state state="open" reason="syn-ack"/>
                <service name="http" product="nginx" version="1.25" conf="10">
                  <cpe>cpe:/a:nginx:nginx:1.25</cpe>
                </service>
                <script id="http-title" output="Example"/>
              </port>
            </ports>
            <os><osmatch name="Linux 5.x" accuracy="95"/></os>
          </host>
        </nmaprun>
        """
    )

    host = parsed["hosts"][0]
    port = host["ports"][0]
    assert parsed["parse_error"] is None
    assert host["addresses"] == ["127.0.0.1"]
    assert host["hostnames"] == ["localhost"]
    assert host["os"][0]["name"] == "Linux 5.x"
    assert port["service"]["name"] == "http"
    assert port["service"]["product"] == "nginx"
    assert port["service"]["cpe"] == ["cpe:/a:nginx:nginx:1.25"]
    assert port["scripts"][0]["id"] == "http-title"
