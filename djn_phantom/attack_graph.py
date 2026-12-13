"""Full attack graph: target, services, findings, credentials, flags,
pivots — rendered as an interactive SVG and exportable as JSON or SVG.

Secret values are masked in the graph; the graph shows structure and
provenance, never the secrets themselves.
"""
from __future__ import annotations

import html
import re

from .target import SERVICE_PLAYBOOKS

COLUMNS = ["target", "service", "finding", "credential", "flag", "pivot"]
COLUMN_TITLES = {
    "target": "Target", "service": "Services", "finding": "Findings / notes",
    "credential": "Credentials", "flag": "Flags", "pivot": "Pivots",
}
_COLORS = {
    "target": "#8b5cf6", "service": "#38bdf8", "finding": "#fbbf24",
    "credential": "#fb7185", "flag": "#7dff9a", "pivot": "#e879f9",
}
_PORT_RE = re.compile(r"\b(?:port\s*)?(\d{2,5})/(?:tcp|udp)\b", re.IGNORECASE)
_PIVOT_WORDS = ("pivot", "tunnel", "chisel", "ligolo", "proxychains",
                "port forward", "internal network", "second host")


def _mask(value: str) -> str:
    value = value or ""
    return (value[:2] + "***") if len(value) > 4 else "***"


def build_graph(store, challenge_id: int, network: dict | None = None) -> dict:
    ch = store.require_challenge(challenge_id)
    nodes: list[dict] = []
    edges: list[dict] = []
    seen: set[str] = set()

    def node(node_id: str, kind: str, label: str, detail: str = "") -> str:
        if node_id not in seen:
            seen.add(node_id)
            nodes.append({"id": node_id, "kind": kind,
                          "label": label[:80], "detail": detail[:300]})
        return node_id

    def edge(source: str, target: str, label: str = "") -> None:
        entry = {"source": source, "target": target, "label": label}
        if entry not in edges:
            edges.append(entry)

    target_label = ch["target"] or ch["name"]
    target_id = node("target:main", "target", target_label,
                     f"{ch['name']} ({ch['category']}, {ch['status']})")

    # Services from an imported network map, else from notes/timeline ports.
    service_ids: dict[str, str] = {}
    if network:
        for host in network.get("hosts", []):
            host_id = target_id
            if host.get("address") and host["address"] != ch["target"]:
                host_id = node(f"target:{host['address']}", "target",
                               host["address"],
                               ", ".join(host.get("hostnames") or []))
                edge(target_id, host_id, "related host")
            for port in host.get("open_ports", []):
                label = f"{port['port']}/{port.get('protocol', 'tcp')} " \
                        f"{port.get('service', '')}".strip()
                sid = node(f"service:{host.get('address', '')}:{port['port']}",
                           "service", label,
                           " ".join(x for x in (port.get("product", ""),
                                                port.get("version", "")) if x))
                edge(host_id, sid, "exposes")
                service_ids[str(port["port"])] = sid
    notes = store.list_notes(challenge_id)
    timeline = store.list_timeline(challenge_id)
    text_blob = "\n".join([n["body"] for n in notes]
                          + [e["detail"] for e in timeline])
    if not service_ids:
        for match in _PORT_RE.finditer(text_blob):
            port = int(match.group(1))
            if port in SERVICE_PLAYBOOKS and str(port) not in service_ids:
                sid = node(f"service:{port}", "service",
                           f"{port}/tcp {SERVICE_PLAYBOOKS[port]['service']}",
                           "Mentioned in notes or timeline.")
                edge(target_id, sid, "exposes")
                service_ids[str(port)] = sid

    # Findings from notes (first line as the label).
    finding_ids = []
    for note in notes[-15:]:
        first = note["body"].strip().splitlines()[0] if note["body"].strip() else ""
        if not first:
            continue
        fid = node(f"finding:note-{note['id']}", "finding", first,
                   note["body"][:300])
        finding_ids.append(fid)
        edge(target_id, fid, "observed")
        for port, sid in service_ids.items():
            if re.search(rf"\b{port}\b", note["body"]):
                edge(sid, fid, "relates to")

    # Credentials and other loot (masked).
    loot = store.list_loot(challenge_id)
    credential_ids: dict[int, str] = {}
    for item in loot:
        if item["kind"] in ("user", "password", "hash", "key", "token"):
            label = item["label"] or f"{item['kind']} {_mask(item['value'])}"
            cid = node(f"credential:{item['id']}", "credential",
                       f"{item['kind']}: {label}",
                       f"Source: {item['source'] or 'unspecified'}; "
                       f"value masked ({_mask(item['value'])})")
            credential_ids[item["id"]] = cid
            edge(target_id, cid, "discovered on")
            for fid in finding_ids:
                edge(fid, cid, "led to")
        elif item["kind"] == "url":
            pid = node(f"pivot:url-{item['id']}", "pivot",
                       item["label"] or item["value"][:60], item["value"][:200])
            edge(target_id, pid, "reachable via")

    # Credential-reuse results link successes into the graph.
    try:
        attempts = store.conn.execute(
            "SELECT * FROM cred_attempts WHERE challenge_id=? ORDER BY id",
            (int(challenge_id),)).fetchall()
    except Exception:
        attempts = []
    for row in attempts:
        attempt = dict(row)
        if attempt["status"] != "success":
            continue
        sid = node(f"service:reuse-{attempt['service']}", "service",
                   attempt["service"].upper(),
                   f"Credential reuse succeeded for "
                   f"{attempt['username']} on {attempt['target']}.")
        edge(target_id, sid, "exposes")
        loot_id = attempt.get("password_loot_id")
        if loot_id in credential_ids:
            edge(credential_ids[loot_id], sid, "authenticated to")
        pid = node(f"pivot:reuse-{attempt['id']}", "pivot",
                   f"Access via {attempt['service'].upper()}",
                   attempt["detail"][:200])
        edge(sid, pid, "grants")

    # Pivots mentioned in notes.
    for note in notes:
        lowered = note["body"].lower()
        if any(word in lowered for word in _PIVOT_WORDS):
            pid = node(f"pivot:note-{note['id']}", "pivot",
                       note["body"].strip().splitlines()[0][:60],
                       note["body"][:300])
            edge(target_id, pid, "pivot noted")

    # Flags (masked), linked from credentials and findings.
    for flag in store.list_flags(challenge_id):
        fid = node(f"flag:{flag['id']}", "flag",
                   f"Flag {_mask(flag['flag'])}",
                   "Matches format." if flag.get("matches_format")
                   else "Recorded flag attempt.")
        edge(target_id, fid, "captured")
        for cid in credential_ids.values():
            edge(cid, fid, "enabled")

    return {
        "challenge_id": int(challenge_id),
        "challenge": ch["name"],
        "target": ch["target"],
        "nodes": nodes,
        "edges": edges,
        "counts": {kind: sum(1 for n in nodes if n["kind"] == kind)
                   for kind in COLUMNS},
    }


def render_svg(graph: dict, width: int = 1180) -> str:
    """Column-layout SVG. Nodes carry data attributes and <title>
    tooltips so the web interface can make them clickable."""
    by_column: dict[str, list[dict]] = {kind: [] for kind in COLUMNS}
    for entry in graph.get("nodes", []):
        by_column.setdefault(entry["kind"], []).append(entry)
    col_width = width // len(COLUMNS)
    row_height = 64
    max_rows = max((len(v) for v in by_column.values()), default=1)
    height = 90 + max(1, max_rows) * row_height
    positions: dict[str, tuple[int, int]] = {}
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}" '
        f'font-family="system-ui, sans-serif" role="img" '
        f'aria-label="Attack graph">',
        f'<rect width="{width}" height="{height}" fill="#0e0b1c"/>',
        '<text x="24" y="34" fill="#b79cff" font-size="18">Attack Graph'
        f' - {html.escape(str(graph.get("challenge", "")))}</text>',
        '<defs><marker id="arrow" markerWidth="8" markerHeight="8" '
        'refX="7" refY="3" orient="auto"><path d="M0,0 L7,3 L0,6" '
        'fill="#8b5cf6"/></marker></defs>',
    ]
    for col, kind in enumerate(COLUMNS):
        x = 16 + col * col_width
        parts.append(
            f'<text x="{x + 8}" y="62" fill="{_COLORS[kind]}" '
            f'font-size="13">{COLUMN_TITLES[kind]}</text>')
        for row, entry in enumerate(by_column.get(kind, [])):
            y = 76 + row * row_height
            positions[entry["id"]] = (x + col_width - 24, y + 22)
            label = entry["label"]
            if len(label) > 26:
                label = label[:25] + "…"
            parts.append(
                f'<g class="graph-node" data-node-id="{html.escape(entry["id"])}" '
                f'data-kind="{kind}" data-label="{html.escape(entry["label"])}" '
                f'data-detail="{html.escape(entry.get("detail", ""))}" '
                f'style="cursor:pointer">'
                f'<title>{html.escape(entry["label"])}'
                f'{": " + html.escape(entry["detail"]) if entry.get("detail") else ""}'
                f'</title>'
                f'<rect x="{x}" y="{y}" width="{col_width - 24}" height="46" '
                f'rx="10" fill="#14102a" stroke="{_COLORS[kind]}"/>'
                f'<text x="{x + 10}" y="{y + 20}" fill="#e6e2f5" '
                f'font-size="12">{html.escape(label)}</text>'
                f'<text x="{x + 10}" y="{y + 37}" fill="#a79fc4" '
                f'font-size="10">{kind}</text></g>')
    # Edges drawn after nodes would cover labels; draw them first in the
    # final document by inserting before the first node group.
    edge_parts = []
    starts: dict[str, tuple[int, int]] = {}
    for col, kind in enumerate(COLUMNS):
        x = 16 + col * col_width
        for row, entry in enumerate(by_column.get(kind, [])):
            starts[entry["id"]] = (x, 76 + row * row_height + 22)
    for entry in graph.get("edges", []):
        source = positions.get(entry["source"])
        target = starts.get(entry["target"])
        if not source or not target:
            continue
        mid = (source[0] + target[0]) // 2
        edge_parts.append(
            f'<path d="M{source[0]},{source[1]} C{mid},{source[1]} '
            f'{mid},{target[1]} {target[0]},{target[1]}" fill="none" '
            f'stroke="#3b2d63" stroke-width="1.5" marker-end="url(#arrow)">'
            f'<title>{html.escape(entry.get("label", ""))}</title></path>')
    insert_at = next((i for i, p in enumerate(parts)
                      if 'class="graph-node"' in p), len(parts) - 1)
    parts[insert_at:insert_at] = edge_parts
    parts.append("</svg>")
    return "\n".join(parts)
