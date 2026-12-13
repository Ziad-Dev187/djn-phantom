"""Packet capture analysis laboratory for Djn Phantom.

Formal, local-only analysis of classic pcap and pcapng captures using the
Python standard library only. The parser decodes Ethernet (including 802.1Q
VLAN tags), IPv4, IPv6, TCP, UDP, ICMP, DNS, HTTP, FTP, and the TLS
handshake fields that are visible without decryption (SNI, ALPN, versions,
and cipher suites). It never opens a socket and never executes a command.

All results are JSON-serializable dictionaries so that the command line and
web interfaces can render them without further conversion.
"""
from __future__ import annotations

import base64
import ipaddress
import re
import struct
from collections import Counter, defaultdict
from urllib.parse import parse_qsl, unquote, urlsplit

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),   # big-endian, microseconds
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),   # little-endian, microseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # big-endian, nanoseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # little-endian, nanoseconds
}

_LINKTYPE_NAMES = {
    0: "BSD loopback",
    1: "Ethernet",
    101: "Raw IP",
    113: "Linux cooked capture",
    276: "Linux cooked capture v2",
}

_ETHERTYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "802.1Q VLAN"}
_IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 47: "GRE", 50: "ESP", 51: "AH"}

_FLAG_RE = re.compile(rb"\b[A-Za-z][A-Za-z0-9_]{1,30}\{[^\s{}]{3,200}\}")
_URL_RE = re.compile(rb"https?://[^\s\"'<>\)\]]+")
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ",
                 b"PATCH ", b"TRACE ", b"CONNECT ")
_TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
              16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 65: "HTTPS"}

_MAX_PACKETS_LISTED = 10_000
_MAX_PAYLOAD_SCAN = 262_144


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Capture container parsing (pcap / pcapng)
# ---------------------------------------------------------------------------

def _parse_classic_pcap(data: bytes, errors: list[str]):
    magic = data[:4]
    endian, resolution = _PCAP_MAGICS[magic]
    if len(data) < 24:
        errors.append("Truncated pcap global header.")
        return [], []
    _magic, major, minor, _tz, _sig, _snaplen, linktype = struct.unpack_from(
        endian + "IHHIIII", data, 0)
    packets = []
    offset = 24
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if offset + incl_len > len(data):
            errors.append("Truncated pcap packet record at end of file.")
            incl_len = len(data) - offset
        frame = data[offset:offset + incl_len]
        offset += incl_len
        packets.append({
            "timestamp": ts_sec + ts_frac / resolution,
            "captured_length": incl_len,
            "original_length": orig_len,
            "linktype": linktype,
            "frame": frame,
        })
    return packets, [{"linktype": linktype,
                      "name": _LINKTYPE_NAMES.get(linktype, f"linktype {linktype}"),
                      "version": f"{major}.{minor}"}]


def _parse_pcapng(data: bytes, errors: list[str]):
    packets: list[dict] = []
    interfaces: list[dict] = []
    endian = "<"
    offset = 0
    while offset + 12 <= len(data):
        block_type_raw = data[offset:offset + 4]
        if block_type_raw == b"\x0a\x0d\x0d\x0a":  # Section Header Block
            byte_order_magic = data[offset + 8:offset + 12]
            if byte_order_magic == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            elif byte_order_magic == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            else:
                errors.append("Invalid pcapng byte-order magic.")
                break
            interfaces = []
        try:
            block_type, block_length = struct.unpack_from(endian + "II", data, offset)
        except struct.error:
            break
        if block_length < 12 or offset + block_length > len(data):
            errors.append("Truncated or invalid pcapng block.")
            break
        body = data[offset + 8:offset + block_length - 4]
        if block_type == 0x00000001 and len(body) >= 8:  # Interface Description
            linktype, _reserved, snaplen = struct.unpack_from(endian + "HHI", body, 0)
            resolution = 1_000_000
            # Options follow; if_tsresol (code 9) may change the resolution.
            opt_off = 8
            while opt_off + 4 <= len(body):
                code, length = struct.unpack_from(endian + "HH", body, opt_off)
                opt_off += 4
                if code == 0:
                    break
                value = body[opt_off:opt_off + length]
                if code == 9 and value:
                    power = value[0]
                    resolution = (2 ** (power & 0x7F)) if power & 0x80 else (10 ** power)
                opt_off += (length + 3) & ~3
            interfaces.append({"linktype": linktype, "snaplen": snaplen,
                               "timestamp_resolution": resolution,
                               "name": _LINKTYPE_NAMES.get(linktype, f"linktype {linktype}")})
        elif block_type == 0x00000006 and len(body) >= 20:  # Enhanced Packet
            interface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack_from(
                endian + "IIIII", body, 0)
            frame = body[20:20 + cap_len]
            iface = interfaces[interface_id] if interface_id < len(interfaces) else {}
            resolution = iface.get("timestamp_resolution", 1_000_000)
            packets.append({
                "timestamp": ((ts_high << 32) | ts_low) / resolution,
                "captured_length": cap_len,
                "original_length": orig_len,
                "linktype": iface.get("linktype", 1),
                "frame": frame,
            })
        elif block_type == 0x00000003 and len(body) >= 4:  # Simple Packet
            orig_len, = struct.unpack_from(endian + "I", body, 0)
            iface = interfaces[0] if interfaces else {}
            packets.append({
                "timestamp": 0.0,
                "captured_length": min(orig_len, len(body) - 4),
                "original_length": orig_len,
                "linktype": iface.get("linktype", 1),
                "frame": body[4:4 + orig_len],
            })
        offset += block_length
    return packets, interfaces


# ---------------------------------------------------------------------------
# Protocol decoders
# ---------------------------------------------------------------------------

def _decode_dns(payload: bytes) -> dict | None:
    if len(payload) < 12:
        return None
    txid, flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", payload, 0)

    def read_name(pos: int, depth: int = 0):
        labels = []
        jumped = False
        end = pos
        while pos < len(payload) and depth < 16:
            length = payload[pos]
            if length == 0:
                if not jumped:
                    end = pos + 1
                break
            if length & 0xC0 == 0xC0:
                if pos + 1 >= len(payload):
                    return None, pos
                pointer = ((length & 0x3F) << 8) | payload[pos + 1]
                if not jumped:
                    end = pos + 2
                jumped = True
                pos = pointer
                depth += 1
                continue
            pos += 1
            if pos + length > len(payload):
                return None, pos
            labels.append(_text(payload[pos:pos + length]))
            pos += length
        else:
            return None, pos
        return ".".join(labels), end

    questions, answers = [], []
    pos = 12
    for _ in range(qd):
        name, pos = read_name(pos)
        if name is None or pos + 4 > len(payload):
            return None
        qtype, qclass = struct.unpack_from(">HH", payload, pos)
        pos += 4
        questions.append({"name": name, "type": _DNS_TYPES.get(qtype, str(qtype)),
                          "class": qclass})
    for _ in range(an + ns + ar):
        name, pos = read_name(pos)
        if name is None or pos + 10 > len(payload):
            break
        rtype, rclass, ttl, rdlen = struct.unpack_from(">HHIH", payload, pos)
        pos += 10
        rdata = payload[pos:pos + rdlen]
        record = {"name": name, "type": _DNS_TYPES.get(rtype, str(rtype)),
                  "class": rclass, "ttl": ttl}
        if rtype == 1 and rdlen == 4:
            record["data"] = str(ipaddress.IPv4Address(rdata))
        elif rtype == 28 and rdlen == 16:
            record["data"] = str(ipaddress.IPv6Address(rdata))
        elif rtype in (2, 5, 12):
            target, _ = read_name(pos)
            record["data"] = target
        elif rtype == 16:
            texts, idx = [], 0
            while idx < len(rdata):
                ln = rdata[idx]
                texts.append(_text(rdata[idx + 1:idx + 1 + ln]))
                idx += 1 + ln
            record["data"] = "".join(texts)
        elif rtype == 15 and rdlen >= 3:
            target, _ = read_name(pos + 2)
            record["data"] = target
            record["preference"] = struct.unpack_from(">H", rdata, 0)[0]
        else:
            record["data"] = rdata.hex()
        answers.append(record)
        pos += rdlen
    return {
        "transaction_id": txid,
        "is_response": bool(flags & 0x8000),
        "opcode": (flags >> 11) & 0xF,
        "response_code": flags & 0xF,
        "authoritative": bool(flags & 0x0400),
        "recursion_desired": bool(flags & 0x0100),
        "recursion_available": bool(flags & 0x0080),
        "questions": questions,
        "answers": answers,
    }


def _parse_http(payload: bytes) -> dict | None:
    is_request = payload.startswith(_HTTP_METHODS)
    is_response = payload.startswith(b"HTTP/")
    if not (is_request or is_response):
        return None
    head, _, body = payload.partition(b"\r\n\r\n")
    if not _:
        head, _, body = payload.partition(b"\n\n")
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    start_line = _text(lines[0]).strip()
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            key, _, value = line.partition(b":")
            headers[_text(key).strip().lower()] = _text(value).strip()
    result: dict = {"headers": headers, "body_length": len(body),
                    "body_preview": _text(body[:512])}
    if is_request:
        parts = start_line.split(" ", 2)
        if len(parts) < 2:
            return None
        result.update({"kind": "request", "method": parts[0], "uri": parts[1],
                       "version": parts[2] if len(parts) > 2 else ""})
        host = headers.get("host", "")
        if parts[1].startswith(("http://", "https://")):
            result["url"] = parts[1]
        elif host:
            result["url"] = f"http://{host}{parts[1]}"
        else:
            result["url"] = parts[1]
    else:
        parts = start_line.split(" ", 2)
        result.update({"kind": "response", "version": parts[0],
                       "status": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None,
                       "reason": parts[2] if len(parts) > 2 else ""})
    result["body"] = body
    return result


def _parse_tls(payload: bytes) -> dict | None:
    """Extract visible TLS handshake metadata (SNI, ALPN, versions)."""
    if len(payload) < 5 or payload[0] not in (20, 21, 22, 23):
        return None
    record_type = payload[0]
    record_version = struct.unpack_from(">H", payload, 1)[0]
    record_length = struct.unpack_from(">H", payload, 3)[0]
    if record_version not in _TLS_VERSIONS and record_version != 0x0300:
        return None
    result: dict = {"record_type": {20: "change_cipher_spec", 21: "alert",
                                    22: "handshake", 23: "application_data"}[record_type],
                    "record_version": _TLS_VERSIONS.get(record_version, hex(record_version)),
                    "record_length": record_length}
    if record_type != 22 or len(payload) < 9:
        return result
    handshake_type = payload[5]
    result["handshake_type"] = {1: "client_hello", 2: "server_hello",
                                11: "certificate", 14: "server_hello_done"}.get(
                                    handshake_type, str(handshake_type))
    body = payload[9:5 + record_length]
    try:
        if handshake_type == 1 and len(body) >= 34:  # ClientHello
            result["client_version"] = _TLS_VERSIONS.get(
                struct.unpack_from(">H", body, 0)[0], hex(struct.unpack_from(">H", body, 0)[0]))
            pos = 34
            session_len = body[pos]
            pos += 1 + session_len
            cipher_len = struct.unpack_from(">H", body, pos)[0]
            pos += 2
            result["cipher_suites"] = [
                f"0x{struct.unpack_from('>H', body, pos + i)[0]:04x}"
                for i in range(0, cipher_len - 1, 2)]
            pos += cipher_len
            compression_len = body[pos]
            pos += 1 + compression_len
            if pos + 2 <= len(body):
                extensions_len = struct.unpack_from(">H", body, pos)[0]
                pos += 2
                ext_end = min(len(body), pos + extensions_len)
                result["extensions"] = []
                while pos + 4 <= ext_end:
                    ext_type, ext_len = struct.unpack_from(">HH", body, pos)
                    ext_data = body[pos + 4:pos + 4 + ext_len]
                    result["extensions"].append(ext_type)
                    if ext_type == 0 and len(ext_data) >= 5:  # server_name
                        name_len = struct.unpack_from(">H", ext_data, 3)[0]
                        result["server_name"] = _text(ext_data[5:5 + name_len])
                    elif ext_type == 16 and len(ext_data) >= 3:  # ALPN
                        protocols, idx = [], 2
                        while idx < len(ext_data):
                            ln = ext_data[idx]
                            protocols.append(_text(ext_data[idx + 1:idx + 1 + ln]))
                            idx += 1 + ln
                        result["alpn"] = protocols
                    elif ext_type == 43 and ext_data:  # supported_versions
                        versions = []
                        for i in range(1, len(ext_data) - 1, 2):
                            code = struct.unpack_from(">H", ext_data, i)[0]
                            if code in _TLS_VERSIONS:
                                versions.append(_TLS_VERSIONS[code])
                        result["supported_versions"] = versions
                    pos += 4 + ext_len
        elif handshake_type == 2 and len(body) >= 38:  # ServerHello
            result["server_version"] = _TLS_VERSIONS.get(
                struct.unpack_from(">H", body, 0)[0], hex(struct.unpack_from(">H", body, 0)[0]))
            pos = 34
            session_len = body[pos]
            pos += 1 + session_len
            if pos + 2 <= len(body):
                result["selected_cipher_suite"] = f"0x{struct.unpack_from('>H', body, pos)[0]:04x}"
    except (IndexError, struct.error):
        result["parse_note"] = "Handshake truncated in this packet."
    return result


def _credentials_from_http(http: dict, src: str, dst: str, packet_no: int) -> list[dict]:
    found = []
    headers = http.get("headers", {})
    auth = headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:], validate=False).decode("utf-8", "replace")
            username, _, password = decoded.partition(":")
            found.append({"protocol": "HTTP Basic", "username": username,
                          "password": password, "source": src, "destination": dst,
                          "packet": packet_no})
        except (ValueError, UnicodeDecodeError):
            pass
    elif auth.lower().startswith("bearer "):
        found.append({"protocol": "HTTP Bearer", "username": None,
                      "password": auth[7:], "source": src, "destination": dst,
                      "packet": packet_no})
    uri = http.get("uri", "")
    if "://" in uri or uri.startswith("/"):
        query = urlsplit(uri).query
        for key, value in parse_qsl(query, keep_blank_values=True):
            if key.lower() in ("password", "passwd", "pwd", "token", "api_key", "secret"):
                found.append({"protocol": "HTTP query", "username": None,
                              "password": value, "field": key, "source": src,
                              "destination": dst, "packet": packet_no})
    body = http.get("body", b"")
    content_type = headers.get("content-type", "")
    if body and ("application/x-www-form-urlencoded" in content_type or b"=" in body[:256]):
        try:
            fields = dict(parse_qsl(body.decode("utf-8", "replace"),
                                    keep_blank_values=True))
        except ValueError:
            fields = {}
        lowered = {key.lower(): value for key, value in fields.items()}
        username = next((lowered[k] for k in ("username", "user", "login", "email")
                         if k in lowered), None)
        password = next((lowered[k] for k in ("password", "passwd", "pwd", "pass")
                         if k in lowered), None)
        if password is not None:
            found.append({"protocol": "HTTP form", "username": username,
                          "password": password, "source": src, "destination": dst,
                          "packet": packet_no})
    return found


# ---------------------------------------------------------------------------
# Packet dissection
# ---------------------------------------------------------------------------

def _dissect(packet: dict, number: int) -> dict:
    frame: bytes = packet["frame"]
    linktype = packet["linktype"]
    info: dict = {"number": number, "timestamp": packet["timestamp"],
                  "length": packet["original_length"],
                  "captured_length": packet["captured_length"],
                  "protocols": [], "info": ""}
    payload = frame
    ethertype = None
    if linktype == 1 and len(frame) >= 14:  # Ethernet
        info["dst_mac"] = _mac(frame[0:6])
        info["src_mac"] = _mac(frame[6:12])
        ethertype = struct.unpack_from(">H", frame, 12)[0]
        payload = frame[14:]
        info["protocols"].append("Ethernet")
        while ethertype == 0x8100 and len(payload) >= 4:  # 802.1Q
            info["vlan"] = struct.unpack_from(">H", payload, 0)[0] & 0x0FFF
            ethertype = struct.unpack_from(">H", payload, 2)[0]
            payload = payload[4:]
            info["protocols"].append("802.1Q")
        if ethertype <= 1500:  # 802.3 LLC length field
            info["protocols"].append("LLC")
            info["payload"] = payload
            return info
    elif linktype == 113 and len(frame) >= 16:  # Linux cooked
        ethertype = struct.unpack_from(">H", frame, 14)[0]
        payload = frame[16:]
        info["protocols"].append("Linux cooked")
    elif linktype == 276 and len(frame) >= 20:  # Linux cooked v2
        ethertype = struct.unpack_from(">H", frame, 0)[0]
        payload = frame[20:]
        info["protocols"].append("Linux cooked v2")
    elif linktype == 0 and len(frame) >= 4:  # BSD loopback
        payload = frame[4:]
        ethertype = 0x0800 if payload and payload[0] >> 4 == 4 else 0x86DD
        info["protocols"].append("Loopback")
    elif linktype == 101:  # Raw IP
        ethertype = 0x0800 if payload and payload[0] >> 4 == 4 else 0x86DD
    else:
        info["protocols"].append(_LINKTYPE_NAMES.get(linktype, f"linktype {linktype}"))
        info["payload"] = payload
        return info

    if ethertype == 0x0806 and len(payload) >= 28:  # ARP
        operation = struct.unpack_from(">H", payload, 6)[0]
        info["protocols"].append("ARP")
        info["src_ip"] = str(ipaddress.IPv4Address(payload[14:18]))
        info["dst_ip"] = str(ipaddress.IPv4Address(payload[24:28]))
        info["info"] = ("ARP request" if operation == 1 else "ARP reply") + \
            f" {info['src_ip']} -> {info['dst_ip']}"
        info["payload"] = b""
        return info

    ip_proto = None
    if ethertype == 0x0800 and len(payload) >= 20 and payload[0] >> 4 == 4:
        ihl = (payload[0] & 0x0F) * 4
        total_length = struct.unpack_from(">H", payload, 2)[0]
        frag = struct.unpack_from(">H", payload, 6)[0]
        info.update({
            "src_ip": str(ipaddress.IPv4Address(payload[12:16])),
            "dst_ip": str(ipaddress.IPv4Address(payload[16:20])),
            "ttl": payload[8],
            "ip_id": struct.unpack_from(">H", payload, 4)[0],
            "fragmented": bool(frag & 0x2000) or bool(frag & 0x1FFF),
        })
        ip_proto = payload[9]
        info["protocols"].append("IPv4")
        payload = payload[ihl:total_length] if total_length >= ihl else payload[ihl:]
    elif ethertype == 0x86DD and len(payload) >= 40 and payload[0] >> 4 == 6:
        payload_length = struct.unpack_from(">H", payload, 4)[0]
        next_header = payload[6]
        info.update({
            "src_ip": str(ipaddress.IPv6Address(payload[8:24])),
            "dst_ip": str(ipaddress.IPv6Address(payload[24:40])),
            "ttl": payload[7],
        })
        info["protocols"].append("IPv6")
        payload = payload[40:40 + payload_length] if payload_length else payload[40:]
        while next_header in (0, 43, 60) and len(payload) >= 2:
            following, ext_len = payload[0], (payload[1] + 1) * 8
            payload = payload[ext_len:]
            next_header = following
        if next_header == 44 and len(payload) >= 8:  # Fragment header
            following = payload[0]
            payload = payload[8:]
            next_header = following
            info["fragmented"] = True
        ip_proto = next_header
    else:
        name = _ETHERTYPES.get(ethertype, f"ethertype 0x{ethertype:04x}" if ethertype else "unknown")
        info["protocols"].append(name)
        info["payload"] = payload
        return info

    proto_name = _IP_PROTOCOLS.get(ip_proto, f"IP protocol {ip_proto}")
    info["ip_protocol"] = proto_name
    app_payload = b""
    if ip_proto == 6 and len(payload) >= 20:  # TCP
        src_port, dst_port, seq, ack = struct.unpack_from(">HHII", payload, 0)
        header_len = (payload[12] >> 4) * 4
        flag_bits = payload[13]
        flags = "".join(letter for bit, letter in
                        ((0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"),
                         (0x08, "P"), (0x20, "U"), (0x40, "E"), (0x80, "C"))
                        if flag_bits & bit)
        info.update({"src_port": src_port, "dst_port": dst_port, "tcp_seq": seq,
                     "tcp_ack": ack, "tcp_flags": flags,
                     "tcp_window": struct.unpack_from(">H", payload, 14)[0]})
        info["protocols"].append("TCP")
        app_payload = payload[header_len:] if header_len >= 20 else b""
        info["info"] = f"{src_port} -> {dst_port} [{flags}] Len={len(app_payload)}"
    elif ip_proto == 17 and len(payload) >= 8:  # UDP
        src_port, dst_port, udp_len = struct.unpack_from(">HHH", payload, 0)
        info.update({"src_port": src_port, "dst_port": dst_port})
        info["protocols"].append("UDP")
        app_payload = payload[8:udp_len] if udp_len >= 8 else payload[8:]
        info["info"] = f"{src_port} -> {dst_port} Len={len(app_payload)}"
    elif ip_proto in (1, 58) and len(payload) >= 2:
        info["protocols"].append(proto_name)
        info["icmp_type"] = payload[0]
        info["icmp_code"] = payload[1]
        info["info"] = f"{proto_name} type {payload[0]} code {payload[1]}"
        app_payload = payload[8:] if len(payload) > 8 else b""
    else:
        info["protocols"].append(proto_name)
        app_payload = payload
    info["payload"] = app_payload
    return info


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_pcap_bytes(data: bytes, filename: str = "capture.pcap") -> dict:
    """Analyze a pcap or pcapng capture held in memory.

    Returns a JSON-serializable dictionary with capture statistics, the
    protocol hierarchy, endpoints, conversations, decoded DNS/HTTP/FTP/TLS
    metadata, and extracted URLs, credentials, flag-shaped strings, and
    transferred file names. Malformed input yields an ``errors`` list
    instead of raising.
    """
    errors: list[str] = []
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes.")
    data = bytes(data)
    if data[:4] in _PCAP_MAGICS:
        capture_format = "pcap"
        raw_packets, interfaces = _parse_classic_pcap(data, errors)
    elif data[:4] == b"\x0a\x0d\x0d\x0a":
        capture_format = "pcapng"
        raw_packets, interfaces = _parse_pcapng(data, errors)
    else:
        return {"filename": filename, "format": "unknown", "size": len(data),
                "errors": ["Unrecognized capture format: expected pcap or pcapng magic."],
                "statistics": {"packets": 0, "bytes": 0},
                "protocols": [], "endpoints": [], "conversations": [],
                "dns": {"queries": [], "responses": []},
                "http": {"requests": [], "responses": []},
                "tls": {"client_hellos": [], "server_hellos": [], "server_names": []},
                "ftp": [], "urls": [], "credentials": [], "flags": [],
                "files": [], "packets": []}

    packets = [_dissect(raw, index + 1) for index, raw in enumerate(raw_packets)]

    protocol_packets: Counter = Counter()
    protocol_bytes: Counter = Counter()
    endpoint_stats: dict[str, dict] = {}
    conversation_stats: dict[tuple, dict] = {}
    dns_queries, dns_responses = [], []
    http_requests, http_responses = [], []
    tls_client, tls_server = [], []
    ftp_events: list[dict] = []
    urls: list[str] = []
    credentials: list[dict] = []
    flags: list[dict] = []
    files: list[dict] = []
    truncated = 0

    def endpoint(address: str, kind: str) -> dict:
        return endpoint_stats.setdefault(address, {
            "address": address, "type": kind, "packets": 0, "bytes": 0,
            "packets_sent": 0, "bytes_sent": 0, "packets_received": 0,
            "bytes_received": 0})

    for packet in packets:
        length = packet["length"]
        if packet["captured_length"] < length:
            truncated += 1
        payload: bytes = packet.pop("payload", b"")
        src_ip, dst_ip = packet.get("src_ip"), packet.get("dst_ip")
        src_port, dst_port = packet.get("src_port"), packet.get("dst_port")
        src_label = f"{src_ip}:{src_port}" if src_ip and src_port else (src_ip or packet.get("src_mac", "?"))
        dst_label = f"{dst_ip}:{dst_port}" if dst_ip and dst_port else (dst_ip or packet.get("dst_mac", "?"))

        # --- application-layer decoding ---------------------------------
        app_protocol = None
        if payload:
            ports = {src_port, dst_port}
            if 53 in ports:
                dns_payload = payload
                if "TCP" in packet["protocols"] and len(payload) >= 2:
                    dns_payload = payload[2:]  # two-byte length prefix
                dns = _decode_dns(dns_payload)
                if dns:
                    app_protocol = "DNS"
                    entry = {**dns, "packet": packet["number"],
                             "source": src_label, "destination": dst_label}
                    (dns_responses if dns["is_response"] else dns_queries).append(entry)
                    names = [q["name"] for q in dns["questions"]]
                    packet["info"] = ("DNS response " if dns["is_response"] else "DNS query ") + \
                        ", ".join(names)
            if app_protocol is None:
                http = _parse_http(payload)
                if http:
                    app_protocol = "HTTP"
                    body = http.pop("body", b"")
                    entry = {**http, "packet": packet["number"],
                             "source": src_label, "destination": dst_label}
                    if http["kind"] == "request":
                        http_requests.append(entry)
                        packet["info"] = f"HTTP {http['method']} {http['uri']}"
                        if entry.get("url"):
                            urls.append(entry["url"])
                    else:
                        http_responses.append(entry)
                        packet["info"] = f"HTTP {http.get('status')} {http.get('reason', '')}".strip()
                    credentials.extend(_credentials_from_http(
                        {**http, "body": body}, src_label, dst_label, packet["number"]))
                    disposition = http["headers"].get("content-disposition", "")
                    name_match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?',
                                           disposition)
                    if name_match:
                        files.append({"name": unquote(name_match.group(1)),
                                      "protocol": "HTTP",
                                      "content_type": http["headers"].get("content-type"),
                                      "size": len(body), "packet": packet["number"],
                                      "source": src_label, "destination": dst_label})
                    elif http["kind"] == "request" and http["method"] in ("PUT", "POST"):
                        path_name = urlsplit(http["uri"]).path.rsplit("/", 1)[-1]
                        if "." in path_name and body:
                            files.append({"name": unquote(path_name), "protocol": "HTTP",
                                          "content_type": http["headers"].get("content-type"),
                                          "size": len(body), "packet": packet["number"],
                                          "source": src_label, "destination": dst_label})
            if app_protocol is None and (443 in {src_port, dst_port} or
                                         (payload and payload[0] in (20, 21, 22, 23))):
                tls = _parse_tls(payload)
                if tls:
                    app_protocol = "TLS"
                    entry = {**tls, "packet": packet["number"],
                             "source": src_label, "destination": dst_label}
                    if tls.get("handshake_type") == "client_hello":
                        tls_client.append(entry)
                        packet["info"] = "TLS ClientHello" + (
                            f" SNI={tls['server_name']}" if tls.get("server_name") else "")
                    elif tls.get("handshake_type") == "server_hello":
                        tls_server.append(entry)
                        packet["info"] = "TLS ServerHello"
                    else:
                        packet["info"] = f"TLS {tls['record_type']}"
            if 21 in {src_port, dst_port}:
                text = _text(payload).strip()
                if text:
                    if app_protocol is None:
                        app_protocol = "FTP"
                    ftp_events.append({"packet": packet["number"], "source": src_label,
                                       "destination": dst_label, "text": text[:256]})
                    packet["info"] = f"FTP {text[:80]}"
                    upper = text.upper()
                    if upper.startswith("USER "):
                        credentials.append({"protocol": "FTP", "username": text[5:].strip(),
                                            "password": None, "source": src_label,
                                            "destination": dst_label,
                                            "packet": packet["number"]})
                    elif upper.startswith("PASS "):
                        password = text[5:].strip()
                        for cred in reversed(credentials):
                            if cred["protocol"] == "FTP" and cred["password"] is None:
                                cred["password"] = password
                                break
                        else:
                            credentials.append({"protocol": "FTP", "username": None,
                                                "password": password, "source": src_label,
                                                "destination": dst_label,
                                                "packet": packet["number"]})
                    elif upper.startswith(("RETR ", "STOR ")):
                        files.append({"name": text[5:].strip(), "protocol": "FTP",
                                      "direction": "download" if upper.startswith("RETR") else "upload",
                                      "packet": packet["number"], "source": src_label,
                                      "destination": dst_label})
            if 110 in {src_port, dst_port} or 143 in {src_port, dst_port}:
                text = _text(payload).strip()
                match = re.match(r"(?i)(?:USER|LOGIN)\s+(\S+)(?:\s+(\S+))?", text)
                if text.upper().startswith("PASS ") or (match and match.group(2)):
                    credentials.append({
                        "protocol": "POP3" if 110 in {src_port, dst_port} else "IMAP",
                        "username": match.group(1) if match else None,
                        "password": text[5:].strip() if text.upper().startswith("PASS ")
                        else match.group(2),
                        "source": src_label, "destination": dst_label,
                        "packet": packet["number"]})
                    if app_protocol is None:
                        app_protocol = "POP3" if 110 in {src_port, dst_port} else "IMAP"

        if app_protocol:
            packet["protocols"].append(app_protocol)
        packet["protocol"] = packet["protocols"][-1] if packet["protocols"] else "unknown"

        # --- generic extraction -----------------------------------------
        scan = payload[:_MAX_PAYLOAD_SCAN]
        for match in _FLAG_RE.finditer(scan):
            value = _text(match.group(0))
            if not any(item["value"] == value for item in flags):
                flags.append({"value": value, "packet": packet["number"],
                              "source": src_label, "destination": dst_label,
                              "protocol": packet["protocol"]})
        for match in _URL_RE.finditer(scan):
            url = _text(match.group(0)).rstrip(".,;")
            if url not in urls:
                urls.append(url)

        # --- statistics --------------------------------------------------
        for name in packet["protocols"]:
            protocol_packets[name] += 1
            protocol_bytes[name] += length
        for address, kind, sent in ((src_ip, "ip", True), (dst_ip, "ip", False),
                                    (packet.get("src_mac"), "mac", True),
                                    (packet.get("dst_mac"), "mac", False)):
            if not address:
                continue
            stats = endpoint(address, kind)
            stats["packets"] += 1
            stats["bytes"] += length
            if sent:
                stats["packets_sent"] += 1
                stats["bytes_sent"] += length
            else:
                stats["packets_received"] += 1
                stats["bytes_received"] += length
        if src_ip and dst_ip:
            transport = packet.get("ip_protocol", "IP")
            end_a = (src_ip, src_port or 0)
            end_b = (dst_ip, dst_port or 0)
            key = (transport, *sorted((end_a, end_b)))
            conv = conversation_stats.setdefault(key, {
                "protocol": transport,
                "endpoint_a": f"{key[1][0]}:{key[1][1]}" if key[1][1] else key[1][0],
                "endpoint_b": f"{key[2][0]}:{key[2][1]}" if key[2][1] else key[2][0],
                "packets": 0, "bytes": 0, "packets_a_to_b": 0, "bytes_a_to_b": 0,
                "packets_b_to_a": 0, "bytes_b_to_a": 0,
                "first_seen": packet["timestamp"], "last_seen": packet["timestamp"],
                "application_protocols": set(),
            })
            conv["packets"] += 1
            conv["bytes"] += length
            if end_a == key[1]:
                conv["packets_a_to_b"] += 1
                conv["bytes_a_to_b"] += length
            else:
                conv["packets_b_to_a"] += 1
                conv["bytes_b_to_a"] += length
            conv["first_seen"] = min(conv["first_seen"], packet["timestamp"])
            conv["last_seen"] = max(conv["last_seen"], packet["timestamp"])
            if app_protocol:
                conv["application_protocols"].add(app_protocol)

    conversations = []
    for conv in conversation_stats.values():
        conv["duration"] = round(conv["last_seen"] - conv["first_seen"], 6)
        conv["application_protocols"] = sorted(conv["application_protocols"])
        conversations.append(conv)
    conversations.sort(key=lambda item: item["bytes"], reverse=True)

    timestamps = [packet["timestamp"] for packet in packets]
    total_bytes = sum(packet["length"] for packet in packets)
    duration = (max(timestamps) - min(timestamps)) if len(timestamps) > 1 else 0.0
    statistics = {
        "packets": len(packets),
        "bytes": total_bytes,
        "captured_bytes": sum(packet["captured_length"] for packet in packets),
        "truncated_packets": truncated,
        "first_packet_time": min(timestamps) if timestamps else None,
        "last_packet_time": max(timestamps) if timestamps else None,
        "duration_seconds": round(duration, 6),
        "average_packet_size": round(total_bytes / len(packets), 2) if packets else 0,
        "packets_per_second": round(len(packets) / duration, 2) if duration > 0 else None,
        "bytes_per_second": round(total_bytes / duration, 2) if duration > 0 else None,
    }

    listed_packets = []
    for packet in packets[:_MAX_PACKETS_LISTED]:
        listed_packets.append({
            key: packet[key] for key in
            ("number", "timestamp", "length", "protocol", "protocols", "info",
             "src_mac", "dst_mac", "src_ip", "dst_ip", "src_port", "dst_port",
             "tcp_flags", "vlan") if key in packet})

    return {
        "filename": filename,
        "format": capture_format,
        "size": len(data),
        "interfaces": interfaces,
        "errors": errors,
        "statistics": statistics,
        "protocols": [{"name": name, "packets": protocol_packets[name],
                       "bytes": protocol_bytes[name],
                       "percentage": round(100 * protocol_packets[name] / len(packets), 2)
                       if packets else 0}
                      for name in sorted(protocol_packets,
                                         key=lambda n: protocol_packets[n], reverse=True)],
        "endpoints": sorted(endpoint_stats.values(),
                            key=lambda item: item["bytes"], reverse=True),
        "conversations": conversations,
        "dns": {"queries": dns_queries, "responses": dns_responses},
        "http": {"requests": http_requests, "responses": http_responses},
        "tls": {"client_hellos": tls_client, "server_hellos": tls_server,
                "server_names": sorted({entry["server_name"] for entry in tls_client
                                        if entry.get("server_name")})},
        "ftp": ftp_events,
        "urls": urls,
        "credentials": credentials,
        "flags": flags,
        "files": files,
        "packets": listed_packets,
        "packets_listed": len(listed_packets),
    }


def summary_markdown(result: dict) -> str:
    """Render an :func:`analyze_pcap_bytes` result as a Markdown report."""
    stats = result.get("statistics", {})
    lines = [
        f"# Packet Capture Analysis: {result.get('filename', 'capture.pcap')}",
        "",
        f"- Format: {result.get('format', 'unknown')}",
        f"- File size: {result.get('size', 0)} bytes",
        f"- Packets: {stats.get('packets', 0)}",
        f"- Captured traffic: {stats.get('bytes', 0)} bytes",
        f"- Duration: {stats.get('duration_seconds', 0)} seconds",
        f"- Average packet size: {stats.get('average_packet_size', 0)} bytes",
    ]
    if result.get("errors"):
        lines += ["", "## Errors", ""]
        lines += [f"- {error}" for error in result["errors"]]
    if result.get("protocols"):
        lines += ["", "## Protocol Hierarchy", "",
                  "| Protocol | Packets | Bytes | Share |", "| --- | ---: | ---: | ---: |"]
        lines += [f"| {item['name']} | {item['packets']} | {item['bytes']} | "
                  f"{item['percentage']}% |" for item in result["protocols"]]
    if result.get("conversations"):
        lines += ["", "## Conversations", "",
                  "| Protocol | Endpoint A | Endpoint B | Packets | Bytes | Applications |",
                  "| --- | --- | --- | ---: | ---: | --- |"]
        lines += [f"| {conv['protocol']} | {conv['endpoint_a']} | {conv['endpoint_b']} | "
                  f"{conv['packets']} | {conv['bytes']} | "
                  f"{', '.join(conv['application_protocols'])} |"
                  for conv in result["conversations"][:50]]
    if result.get("endpoints"):
        lines += ["", "## Endpoints", "",
                  "| Address | Type | Packets | Bytes | Sent | Received |",
                  "| --- | --- | ---: | ---: | ---: | ---: |"]
        lines += [f"| {item['address']} | {item['type']} | {item['packets']} | "
                  f"{item['bytes']} | {item['bytes_sent']} | {item['bytes_received']} |"
                  for item in result["endpoints"][:50]]
    dns = result.get("dns", {})
    if dns.get("queries") or dns.get("responses"):
        lines += ["", "## DNS", ""]
        for query in dns.get("queries", []):
            for question in query["questions"]:
                lines.append(f"- Query (packet {query['packet']}): "
                             f"{question['name']} {question['type']}")
        for response in dns.get("responses", []):
            for answer in response["answers"]:
                lines.append(f"- Answer (packet {response['packet']}): {answer['name']} "
                             f"{answer['type']} {answer.get('data')}")
    http = result.get("http", {})
    if http.get("requests") or http.get("responses"):
        lines += ["", "## HTTP", ""]
        for request in http.get("requests", []):
            lines.append(f"- Request (packet {request['packet']}): {request['method']} "
                         f"{request.get('url', request['uri'])}")
        for response in http.get("responses", []):
            lines.append(f"- Response (packet {response['packet']}): "
                         f"{response.get('status')} {response.get('reason', '')}".rstrip())
    tls = result.get("tls", {})
    if tls.get("server_names"):
        lines += ["", "## TLS Server Names (SNI)", ""]
        lines += [f"- {name}" for name in tls["server_names"]]
    for title, key, render in (
        ("URLs", "urls", lambda item: item),
        ("Flag-Shaped Strings", "flags", lambda item: f"`{item['value']}` (packet {item['packet']})"),
        ("Transferred Files", "files",
         lambda item: f"{item['name']} via {item['protocol']} (packet {item['packet']})"),
        ("Credentials", "credentials",
         lambda item: f"{item['protocol']}: {item.get('username')} / {item.get('password')} "
                      f"(packet {item['packet']})"),
    ):
        if result.get(key):
            lines += ["", f"## {title}", ""]
            lines += [f"- {render(item)}" for item in result[key]]
    return "\n".join(lines) + "\n"
