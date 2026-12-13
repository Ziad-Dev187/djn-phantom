"""Network map: parse nmap XML into structured data and an SVG diagram."""
from __future__ import annotations

import html
import xml.etree.ElementTree as ET


def parse_nmap_xml(data: bytes | str) -> dict:
    if isinstance(data, bytes):
        data = data.decode("utf-8", "replace")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("Not an nmap XML document (missing <nmaprun>).")
    hosts = []
    for host in root.findall("host"):
        addresses = {a.get("addrtype"): a.get("addr")
                     for a in host.findall("address")}
        hostnames = [h.get("name") for h in host.findall("hostnames/hostname")
                     if h.get("name")]
        status = host.find("status")
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            service = port.find("service")
            ports.append({
                "port": int(port.get("portid", 0)),
                "protocol": port.get("protocol", "tcp"),
                "state": state.get("state") if state is not None else "",
                "service": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
            })
        os_match = host.find("os/osmatch")
        hosts.append({
            "address": addresses.get("ipv4") or addresses.get("ipv6") or "",
            "mac": addresses.get("mac", ""),
            "hostnames": hostnames,
            "status": status.get("state") if status is not None else "",
            "os": os_match.get("name", "") if os_match is not None else "",
            "ports": sorted(ports, key=lambda p: p["port"]),
            "open_ports": [p for p in ports if p["state"] == "open"],
        })
    return {"scanner": root.get("scanner", "nmap"),
            "args": root.get("args", ""),
            "hosts": hosts,
            "host_count": len(hosts),
            "open_port_count": sum(len(h["open_ports"]) for h in hosts)}


def render_svg(network: dict, width: int = 960) -> str:
    hosts = network.get("hosts") or []
    row_height = 92
    height = max(140, 70 + len(hosts) * row_height)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}" '
        f'font-family="system-ui, sans-serif">',
        f'<rect width="{width}" height="{height}" fill="#0e0b1c"/>',
        '<text x="24" y="36" fill="#b79cff" font-size="18">Network Map</text>',
        f'<text x="24" y="56" fill="#a79fc4" font-size="12">'
        f'{network.get("host_count", 0)} host(s), '
        f'{network.get("open_port_count", 0)} open port(s)</text>',
    ]
    for index, host in enumerate(hosts):
        y = 76 + index * row_height
        title = host["address"]
        if host["hostnames"]:
            title += "  (" + ", ".join(host["hostnames"]) + ")"
        parts.append(
            f'<rect x="24" y="{y}" width="{width - 48}" height="{row_height - 14}" '
            f'rx="10" fill="#14102a" stroke="#3b2d63"/>')
        parts.append(
            f'<text x="40" y="{y + 26}" fill="#e6e2f5" font-size="15">'
            f'{html.escape(title)}</text>')
        meta = " · ".join(x for x in [host["status"], host["os"]] if x)
        parts.append(
            f'<text x="40" y="{y + 46}" fill="#a79fc4" font-size="12">'
            f'{html.escape(meta)}</text>')
        x = 40
        for port in host["open_ports"][:10]:
            label = f'{port["port"]}/{port["protocol"]} {port["service"]}'.strip()
            box_w = 26 + len(label) * 7
            if x + box_w > width - 40:
                break
            parts.append(
                f'<rect x="{x}" y="{y + 54}" width="{box_w}" height="18" rx="9" '
                f'fill="#241547" stroke="#8b5cf6"/>')
            parts.append(
                f'<text x="{x + 10}" y="{y + 67}" fill="#7dff9a" '
                f'font-size="11">{html.escape(label)}</text>')
            x += box_w + 8
    parts.append("</svg>")
    return "\n".join(parts)
