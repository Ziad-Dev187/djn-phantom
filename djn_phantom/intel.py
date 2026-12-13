"""Shodan and Censys intelligence lookups with the operator's own keys.

Keys are stored encrypted in the local vault and are never returned by
config_status, never included in normalised results, and redacted from
every error message. Every lookup requires explicit confirmation, which
represents an explicit operator request to contact the provider. The
transport is injectable so tests run entirely against local mocks.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request

PROVIDERS = ("shodan", "censys")
_SHODAN_BASE = "https://api.shodan.io"
_CENSYS_BASE = "https://search.censys.io/api/v2"
_BANNER_LIMIT = 500
_TIMEOUT = 20
_USER_AGENT = "Djn-Phantom/1.2.0"


def configure(store, provider: str, api_key: str, api_id: str = "") -> dict:
    """Store provider credentials encrypted. Censys needs id and secret."""
    provider = (provider or "").strip().lower()
    if provider not in PROVIDERS:
        raise ValueError(f"Unknown intel provider: {provider}. "
                         f"Supported: {', '.join(PROVIDERS)}.")
    api_key = (api_key or "").strip()
    api_id = (api_id or "").strip()
    if not api_key:
        raise ValueError("An API key is required.")
    if provider == "shodan":
        store.set_secret("intel_shodan_api_key", api_key)
    else:
        if not api_id:
            raise ValueError("Censys requires both an API ID and an API "
                             "secret.")
        store.set_secret("intel_censys_api_id", api_id)
        store.set_secret("intel_censys_api_secret", api_key)
    return config_status(store)


def config_status(store) -> dict:
    """Report configuration state only; keys are never returned."""
    return {
        "shodan": {"configured": bool(
            store.get_secret("intel_shodan_api_key"))},
        "censys": {"configured": bool(
            store.get_secret("intel_censys_api_id")
            and store.get_secret("intel_censys_api_secret"))},
    }


def _redact(value, secrets):
    needles = []
    for secret in secrets:
        if secret:
            needles.append(secret)
            needles.append(urllib.parse.quote(secret, safe=""))
            needles.append(base64.b64encode(
                secret.encode("utf-8")).decode("ascii"))
    if isinstance(value, str):
        for needle in needles:
            if needle:
                value = value.replace(needle, "[redacted]")
        return value
    if isinstance(value, dict):
        return {_redact(k, secrets): _redact(v, secrets)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(item, secrets) for item in value]
    return value


def _require_confirm(confirm: bool, provider: str) -> None:
    if not confirm:
        raise ValueError(
            f"A {provider} lookup contacts an external provider and "
            "requires explicit confirmation.")


def _validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address((ip or "").strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {ip}") from exc


def _validate_query(query: str) -> str:
    query = (query or "").strip()
    if not query:
        raise ValueError("Search query is empty.")
    if len(query) > 500:
        raise ValueError("Search query exceeds 500 characters.")
    if any(ord(ch) < 32 for ch in query):
        raise ValueError("Search query contains control characters.")
    return query


def _default_transport(url: str, headers: dict):
    request = urllib.request.Request(
        url, method="GET",
        headers={**headers, "User-Agent": _USER_AGENT,
                 "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
            body = response.read().decode("utf-8", "replace")
            status = int(response.status)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        status = int(exc.code)
    except urllib.error.URLError as exc:
        raise ValueError(f"Could not reach the intel provider: "
                         f"{exc.reason}") from exc
    try:
        payload = json.loads(body) if body else {}
    except json.JSONDecodeError:
        payload = {"error": "Provider returned a non-JSON response."}
    return status, payload


def _call(transport, url: str, headers: dict, secrets, provider: str):
    fn = transport or _default_transport
    try:
        status, payload = fn(url, headers)
    except ValueError as exc:
        raise ValueError(_redact(str(exc), secrets)) from exc
    except Exception as exc:  # transport failure; never leak the key
        raise ValueError(_redact(
            f"{provider} request failed: {exc}", secrets)) from exc
    if not isinstance(payload, dict):
        payload = {"data": payload}
    if int(status) != 200:
        detail = payload.get("error") or payload.get("message") or ""
        message = f"{provider} returned HTTP {int(status)}"
        if detail:
            message += f": {detail}"
        raise ValueError(_redact(message, secrets))
    return _redact(payload, secrets)


def _truncate(text, limit: int = _BANNER_LIMIT) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def _shodan_key(store) -> str:
    key = store.get_secret("intel_shodan_api_key")
    if not key:
        raise ValueError("Shodan is not configured. Store an API key "
                         "first.")
    return key


def _normalise_shodan_host(payload: dict) -> dict:
    services = []
    for entry in payload.get("data") or []:
        if not isinstance(entry, dict):
            continue
        services.append({
            "port": entry.get("port"),
            "transport": entry.get("transport", ""),
            "product": entry.get("product", ""),
            "version": entry.get("version", ""),
            "banner": _truncate(entry.get("data", "")),
        })
    vulns = payload.get("vulns") or []
    if isinstance(vulns, dict):
        vulns = sorted(vulns.keys())
    return {
        "provider": "shodan",
        "ip": payload.get("ip_str") or payload.get("ip") or "",
        "org": payload.get("org", ""),
        "isp": payload.get("isp", ""),
        "asn": payload.get("asn", ""),
        "hostnames": payload.get("hostnames") or [],
        "domains": payload.get("domains") or [],
        "location": {
            "country": payload.get("country_name", ""),
            "city": payload.get("city", ""),
            "region": payload.get("region_code", ""),
        },
        "ports": payload.get("ports") or
                 sorted({s["port"] for s in services
                         if s["port"] is not None}),
        "services": services,
        "vulns": list(vulns),
        "last_update": payload.get("last_update", ""),
    }


def shodan_host(store, ip: str, confirm: bool = False,
                transport=None) -> dict:
    _require_confirm(confirm, "Shodan")
    ip = _validate_ip(ip)
    key = _shodan_key(store)
    url = (f"{_SHODAN_BASE}/shodan/host/{urllib.parse.quote(ip)}"
           f"?key={urllib.parse.quote(key, safe='')}")
    payload = _call(transport, url, {}, [key], "Shodan")
    return _normalise_shodan_host(payload)


def shodan_search(store, query: str, confirm: bool = False,
                  transport=None) -> dict:
    _require_confirm(confirm, "Shodan")
    query = _validate_query(query)
    key = _shodan_key(store)
    url = (f"{_SHODAN_BASE}/shodan/host/search"
           f"?key={urllib.parse.quote(key, safe='')}"
           f"&query={urllib.parse.quote(query)}")
    payload = _call(transport, url, {}, [key], "Shodan")
    matches = [_normalise_shodan_host(entry)
               for entry in payload.get("matches") or []
               if isinstance(entry, dict)]
    return {"provider": "shodan", "query": query,
            "total": int(payload.get("total") or len(matches)),
            "matches": matches}


def censys_host(store, ip: str, confirm: bool = False,
                transport=None) -> dict:
    _require_confirm(confirm, "Censys")
    ip = _validate_ip(ip)
    api_id = store.get_secret("intel_censys_api_id")
    api_secret = store.get_secret("intel_censys_api_secret")
    if not api_id or not api_secret:
        raise ValueError("Censys is not configured. Store an API ID and "
                         "secret first.")
    credentials = f"{api_id}:{api_secret}"
    token = base64.b64encode(credentials.encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {token}",
               "Accept": "application/json"}
    url = f"{_CENSYS_BASE}/hosts/{urllib.parse.quote(ip)}"
    secrets = [api_id, api_secret, credentials, token]
    payload = _call(transport, url, headers, secrets, "Censys")
    result = payload.get("result") if isinstance(
        payload.get("result"), dict) else payload
    services = []
    vulns: list[str] = []
    for entry in result.get("services") or []:
        if not isinstance(entry, dict):
            continue
        software = entry.get("software") or []
        services.append({
            "port": entry.get("port"),
            "transport": entry.get("transport_protocol", ""),
            "service": entry.get("service_name", ""),
            "product": (software[0].get("product", "")
                        if software and isinstance(software[0], dict)
                        else ""),
            "banner": _truncate(entry.get("banner", "")),
        })
        for vuln in entry.get("vulnerabilities") or []:
            name = vuln.get("id") if isinstance(vuln, dict) else str(vuln)
            if name and name not in vulns:
                vulns.append(name)
    location = result.get("location") or {}
    autonomous = result.get("autonomous_system") or {}
    return {
        "provider": "censys",
        "ip": result.get("ip") or ip,
        "org": autonomous.get("name", ""),
        "asn": autonomous.get("asn", ""),
        "hostnames": result.get("dns", {}).get("reverse_dns", {})
                           .get("names", [])
                     if isinstance(result.get("dns"), dict) else [],
        "location": {
            "country": location.get("country", ""),
            "city": location.get("city", ""),
            "region": location.get("province", ""),
        },
        "ports": sorted({s["port"] for s in services
                         if s["port"] is not None}),
        "services": services,
        "vulns": vulns,
        "last_updated": result.get("last_updated_at", ""),
    }
