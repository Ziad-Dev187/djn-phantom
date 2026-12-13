"""Same-origin web crawler and API-surface analysis for CTF targets.

Crawling requires explicit confirmation, stays on the origin of the start
URL, and blocks cloud metadata hosts. A ``fetcher`` callable may be injected
(for tests or custom transports); it receives ``(url, headers)`` (or just
``(url)``) and must return a dict with ``status``, ``headers``, ``body`` and
optionally ``url`` (the final URL after any redirects it chose to follow).
No credentials are ever echoed back in results.
"""
from __future__ import annotations

import inspect
import json
import re
import urllib.error
import urllib.request
from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urljoin, urlparse

MAX_BODY = 2 * 1024 * 1024
MAX_SCRIPTS = 40
BLOCKED_HOSTS = {
    "169.254.169.254", "metadata.google.internal", "metadata",
    "100.100.100.200", "fd00:ec2::254", "169.254.170.2",
}
_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "#")
_STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css",
               ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".pdf",
               ".zip", ".gz", ".tar", ".webp", ".avif")
_ENDPOINT_RE = re.compile(
    r"""["'`](/(?:api|v\d+|graphql|rest|auth|admin|internal|debug|actuator)"""
    r"""[A-Za-z0-9_\-./~%{}:?&=+#]*)["'`]""")
_FETCH_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\$\.(?:get|post|ajax)|XMLHttpRequest|"""
    r"""open)\s*\(\s*["'`]([^"'`\s]{1,300})["'`]""")
_URL_IN_JS_RE = re.compile(r"""["'`](https?://[^"'`\s<>]{4,300})["'`]""")


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (parsed.scheme.lower(), (parsed.hostname or "").lower(), port)


def validate_url(url: str) -> str:
    """Reject non-HTTP(S) URLs, embedded credentials and metadata hosts."""
    parsed = urlparse(url or "")
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are supported.")
    if not parsed.hostname:
        raise ValueError("URL has no host.")
    if parsed.hostname.lower() in BLOCKED_HOSTS:
        raise ValueError("Cloud metadata addresses are blocked.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not accepted; use headers.")
    return url


def _normalize(url: str) -> str:
    return urldefrag(url)[0]


def _default_fetcher(url: str, headers: dict) -> dict:
    request = urllib.request.Request(url, method="GET")
    for key, value in headers.items():
        if "\n" in str(key) or "\n" in str(value):
            raise ValueError("Header contains a newline.")
        request.add_header(str(key), str(value))
    request.add_header("User-Agent", "Djn-Phantom Crawler")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=15) as response:
            status, resp_headers = response.status, dict(response.headers.items())
            raw = response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        status = exc.code
        resp_headers = dict(exc.headers.items()) if exc.headers else {}
        raw = exc.read(MAX_BODY + 1) if exc.fp else b""
    return {"status": status, "headers": resp_headers,
            "body": raw[:MAX_BODY].decode("utf-8", "replace"), "url": url,
            "truncated": len(raw) > MAX_BODY}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _call_fetcher(fetcher, url: str, headers: dict) -> dict:
    try:
        params = [p for p in inspect.signature(fetcher).parameters.values()
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD,
                                p.VAR_POSITIONAL)]
    except (TypeError, ValueError):
        params = []
    if len(params) == 1 and params[0].kind != params[0].VAR_POSITIONAL:
        result = fetcher(url)
    else:
        result = fetcher(url, dict(headers))
    if not isinstance(result, dict):
        raise ValueError("Fetcher must return a dict.")
    body = result.get("body", "")
    if isinstance(body, bytes):
        body = body[:MAX_BODY].decode("utf-8", "replace")
    return {"status": int(result.get("status", 0) or 0),
            "headers": {str(k).lower(): str(v)
                        for k, v in (result.get("headers") or {}).items()},
            "body": str(body)[:MAX_BODY],
            "url": result.get("url") or url,
            "truncated": bool(result.get("truncated"))}


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.scripts: list[str] = []
        self.inline_scripts: list[str] = []
        self.forms: list[dict] = []
        self.title = ""
        self._in_title = False
        self._in_script = False
        self._script_buf: list[str] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "a" and attr.get("href"):
            self.links.append((attr["href"], attr.get("title", "")))
        elif tag in ("link", "img", "iframe", "frame", "source") :
            ref = attr.get("href") or attr.get("src")
            if ref:
                self.links.append((ref, tag))
        elif tag == "script":
            if attr.get("src"):
                self.scripts.append(attr["src"])
            else:
                self._in_script, self._script_buf = True, []
        elif tag == "form":
            self._form = {"action": attr.get("action", ""),
                          "method": (attr.get("method") or "GET").upper(),
                          "enctype": attr.get("enctype", ""), "inputs": []}
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            if attr.get("name"):
                self._form["inputs"].append({
                    "name": attr["name"],
                    "type": (attr.get("type") or tag).lower(),
                    # Never record password values.
                    "value": "" if (attr.get("type") or "").lower() == "password"
                             else attr.get("value", "")[:200],
                })

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_script:
            self._in_script = False
            text = "".join(self._script_buf).strip()
            if text:
                self.inline_scripts.append(text)
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data.strip()
        if self._in_script:
            self._script_buf.append(data)


def extract_js_endpoints(js_text: str, base_url: str = "") -> list[str]:
    """Extract likely API endpoint paths referenced from JavaScript source."""
    found: set[str] = set()
    for pattern in (_ENDPOINT_RE, _FETCH_RE):
        for match in pattern.findall(js_text or ""):
            candidate = match.strip()
            if candidate.startswith(("http://", "https://", "/")):
                found.add(_normalize(urljoin(base_url, candidate))
                          if base_url else candidate)
    for match in _URL_IN_JS_RE.findall(js_text or ""):
        if any(token in match for token in ("/api", "/graphql", "/v1", "/v2")):
            found.add(_normalize(match))
    return sorted(found)


def crawl(start_url: str, confirm: bool = False, max_depth: int = 2,
          max_pages: int = 30, headers: dict | None = None,
          auth_headers: dict | None = None, fetcher=None) -> dict:
    """Breadth-first same-origin crawl.

    Raises ``ValueError`` without ``confirm=True``, for metadata hosts, or
    for a malformed start URL. When ``auth_headers`` are supplied, the crawl
    is repeated with them and an ``auth_comparison`` section is attached.
    """
    if not confirm:
        raise ValueError("Crawling requires explicit confirmation.")
    validate_url(start_url)
    max_depth = max(0, min(int(max_depth), 6))
    max_pages = max(1, min(int(max_pages), 500))
    fetch = fetcher or _default_fetcher
    base_headers = dict(headers or {})
    result = _crawl_once(start_url, max_depth, max_pages, base_headers, fetch)
    if auth_headers:
        merged = {**base_headers, **dict(auth_headers)}
        authenticated = _crawl_once(start_url, max_depth, max_pages, merged, fetch)
        result["authenticated"] = {
            key: authenticated[key] for key in
            ("pages", "links", "scripts", "js_endpoints", "parameters",
             "forms", "summary")}
        result["auth_comparison"] = compare_auth_states(result, authenticated)
    return result


def _crawl_once(start_url, max_depth, max_pages, headers, fetch) -> dict:
    start_url = _normalize(start_url)
    origin = _origin(start_url)
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    seen: set[str] = {start_url}
    pages, errors = [], []
    links: dict[str, dict] = {}
    scripts: set[str] = set()
    js_endpoints: set[str] = set()
    parameters: dict[tuple[str, str], dict] = {}
    forms: list[dict] = []
    external_links: set[str] = set()

    def note_parameters(url: str, source: str) -> None:
        for name, _value in parse_qsl(urlparse(url).query, keep_blank_values=True):
            parameters.setdefault((urlparse(url).path, name),
                                  {"name": name, "url": url, "source": source})

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        try:
            response = _call_fetcher(fetch, url, headers)
        except Exception as exc:  # fetcher/network failure: record, continue
            errors.append({"url": url, "error": str(exc)[:300]})
            continue
        final_url = _normalize(response["url"])
        if _origin(final_url) != origin:
            errors.append({"url": url,
                           "error": "Redirect left the origin; not followed."})
            continue
        if (urlparse(final_url).hostname or "").lower() in BLOCKED_HOSTS:
            errors.append({"url": url, "error": "Metadata host blocked."})
            continue
        content_type = response["headers"].get("content-type", "")
        body = response["body"]
        page = {"url": final_url, "status": response["status"], "depth": depth,
                "content_type": content_type, "size": len(body),
                "title": "", "truncated": response["truncated"]}
        pages.append(page)
        note_parameters(final_url, "query")

        location = response["headers"].get("location", "")
        if response["status"] in (301, 302, 303, 307, 308) and location:
            target = _normalize(urljoin(final_url, location))
            page["redirect_to"] = target
            if _origin(target) == origin and target not in seen \
                    and depth < max_depth:
                seen.add(target)
                queue.append((target, depth + 1))
            continue

        is_html = "html" in content_type or body.lstrip()[:1] == "<"
        is_js = "javascript" in content_type or final_url.endswith(".js")
        if is_js:
            js_endpoints.update(extract_js_endpoints(body, final_url))
            continue
        if not is_html:
            if "json" in content_type:
                js_endpoints.update(extract_js_endpoints(body, final_url))
            continue

        parser = _PageParser()
        try:
            parser.feed(body)
        except Exception:
            pass
        page["title"] = parser.title[:200]

        for href, _text in parser.links:
            if href.lower().startswith(_SKIP_SCHEMES):
                continue
            absolute = _normalize(urljoin(final_url, href))
            if urlparse(absolute).scheme not in ("http", "https"):
                continue
            if _origin(absolute) != origin:
                external_links.add(absolute)
                continue
            links.setdefault(absolute, {"url": absolute, "source": final_url})
            note_parameters(absolute, "link")
            if depth < max_depth and absolute not in seen \
                    and not urlparse(absolute).path.lower().endswith(_STATIC_EXT):
                seen.add(absolute)
                queue.append((absolute, depth + 1))

        for src in parser.scripts:
            absolute = _normalize(urljoin(final_url, src))
            if _origin(absolute) == origin:
                scripts.add(absolute)
                links.setdefault(absolute, {"url": absolute, "source": final_url})
        for inline in parser.inline_scripts:
            js_endpoints.update(extract_js_endpoints(inline, final_url))
        for form in parser.forms:
            action = _normalize(urljoin(final_url, form["action"] or final_url))
            record = {**form, "action": action, "source": final_url}
            forms.append(record)
            for field in form["inputs"]:
                parameters.setdefault((urlparse(action).path, field["name"]),
                                      {"name": field["name"], "url": action,
                                       "source": "form"})

    # Fetch same-origin scripts (bounded) to mine API endpoints from them.
    fetched_scripts = 0
    for script_url in sorted(scripts):
        if fetched_scripts >= MAX_SCRIPTS:
            break
        if any(page["url"] == script_url for page in pages):
            continue
        try:
            response = _call_fetcher(fetch, script_url, headers)
        except Exception as exc:
            errors.append({"url": script_url, "error": str(exc)[:300]})
            continue
        fetched_scripts += 1
        if response["status"] == 200:
            js_endpoints.update(extract_js_endpoints(response["body"], script_url))

    same_origin_endpoints = sorted(
        e for e in js_endpoints if _origin(e) == origin)
    result = {
        "start_url": start_url,
        "origin": f"{origin[0]}://{origin[1]}:{origin[2]}",
        "pages": pages,
        "links": sorted(links.values(), key=lambda item: item["url"]),
        "external_links": sorted(external_links),
        "scripts": sorted(scripts),
        "js_endpoints": same_origin_endpoints,
        "parameters": sorted(parameters.values(),
                             key=lambda item: (item["url"], item["name"])),
        "forms": forms,
        "errors": errors,
    }
    result["parameter_names"] = sorted({p["name"] for p in result["parameters"]})
    result["summary"] = {
        "pages": len(pages), "links": len(result["links"]),
        "external_links": len(external_links), "scripts": len(scripts),
        "js_endpoints": len(same_origin_endpoints),
        "parameters": len(result["parameters"]), "forms": len(forms),
        "errors": len(errors),
        "statuses": sorted({page["status"] for page in pages}),
    }
    result["checklist"] = _crawl_checklist(result)
    return result


def _crawl_checklist(result: dict) -> list[str]:
    checks = []
    if result["forms"]:
        checks.append("Test every form for CSRF tokens, injection and "
                      "mass assignment on its fields.")
    if result["parameters"]:
        checks.append("Fuzz each discovered parameter for injection, IDOR "
                      "and reflected content.")
    if result["js_endpoints"]:
        checks.append("Call each JavaScript-discovered API endpoint without "
                      "authentication and with a low-privilege account.")
    if any(page["status"] in (401, 403) for page in result["pages"]):
        checks.append("Revisit 401/403 pages with authenticated and "
                      "privilege-escalated sessions.")
    if result["scripts"]:
        checks.append("Review bundled scripts for hard-coded keys, debug "
                      "routes and source-map references.")
    checks.append("Check security headers and cookie flags on every page.")
    return checks


def _page_map(state) -> dict[str, int]:
    pages = state.get("pages", []) if isinstance(state, dict) else (state or [])
    return {page["url"]: page.get("status", 0) for page in pages
            if isinstance(page, dict) and page.get("url")}


def _url_set(state, key: str) -> set[str]:
    if not isinstance(state, dict):
        return set()
    values = state.get(key, []) or []
    return {v["url"] if isinstance(v, dict) else str(v) for v in values}


def compare_auth_states(anon, auth) -> dict:
    """Diff an anonymous crawl against an authenticated crawl."""
    anon_pages, auth_pages = _page_map(anon), _page_map(auth)
    status_changes = [
        {"url": url, "anon_status": anon_pages[url],
         "auth_status": auth_pages[url]}
        for url in sorted(set(anon_pages) & set(auth_pages))
        if anon_pages[url] != auth_pages[url]]
    only_auth = sorted(set(auth_pages) - set(anon_pages))
    only_anon = sorted(set(anon_pages) - set(auth_pages))
    new_links = sorted(_url_set(auth, "links") - _url_set(anon, "links"))
    new_endpoints = sorted(_url_set(auth, "js_endpoints")
                           - _url_set(anon, "js_endpoints"))
    anon_params = {p["name"] for p in (anon.get("parameters", [])
                                       if isinstance(anon, dict) else [])}
    auth_params = {p["name"] for p in (auth.get("parameters", [])
                                       if isinstance(auth, dict) else [])}
    return {
        "only_authenticated": only_auth,
        "only_anonymous": only_anon,
        "common_pages": sorted(set(anon_pages) & set(auth_pages)),
        "status_changes": status_changes,
        "new_links": new_links,
        "new_js_endpoints": new_endpoints,
        "new_parameters": sorted(auth_params - anon_params),
        "summary": {
            "only_authenticated": len(only_auth),
            "only_anonymous": len(only_anon),
            "status_changes": len(status_changes),
            "new_links": len(new_links),
            "new_js_endpoints": len(new_endpoints),
        },
        "checklist": [
            "Request each authenticated-only URL anonymously and confirm "
            "the server (not only the UI) rejects it.",
            "Repeat authenticated-only requests with a second, "
            "lower-privilege account to test horizontal authorization.",
            "Inspect status changes for login redirects that leak content.",
        ],
    }


# --------------------------------------------------------------------------
# OpenAPI / Swagger analysis
# --------------------------------------------------------------------------

_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
_ID_PARAM = re.compile(r"(^id$|_id$|Id$|uuid|guid)", re.IGNORECASE)


def _as_document(document) -> dict:
    if isinstance(document, str):
        document = json.loads(document)
    if not isinstance(document, dict):
        raise ValueError("Document must be a dict or a JSON string.")
    return document


def analyze_openapi(document) -> dict:
    """Summarize an OpenAPI/Swagger document into endpoints and checklists."""
    doc = _as_document(document)
    paths = doc.get("paths") or {}
    global_security = doc.get("security")
    endpoints: list[dict] = []
    checklists: dict[str, list[str]] = {
        "authentication": [], "authorization": [], "injection": [],
        "data_exposure": [], "abuse": [],
    }

    def add(category: str, text: str) -> None:
        if text not in checklists[category]:
            checklists[category].append(text)

    for path in sorted(paths):
        item = paths[path] or {}
        shared_params = item.get("parameters") or []
        for method in _METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            params = []
            for param in list(shared_params) + list(operation.get("parameters") or []):
                if not isinstance(param, dict):
                    continue
                if "$ref" in param:
                    params.append({"name": param["$ref"].rsplit("/", 1)[-1],
                                   "in": "ref", "required": False})
                else:
                    params.append({"name": param.get("name", ""),
                                   "in": param.get("in", ""),
                                   "required": bool(param.get("required"))})
            security = operation.get("security", global_security)
            auth_required = bool(security)
            label = f"{method.upper()} {path}"
            endpoints.append({
                "method": method.upper(), "path": path,
                "operation_id": operation.get("operationId", ""),
                "summary": operation.get("summary", ""),
                "tags": operation.get("tags") or [],
                "parameters": params,
                "auth_required": auth_required,
                "deprecated": bool(operation.get("deprecated")),
                "has_request_body": "requestBody" in operation,
            })
            if not auth_required:
                add("authentication",
                    f"{label} declares no security: confirm it is meant to "
                    "be public and returns no private data.")
            if any(_ID_PARAM.search(p["name"]) for p in params):
                add("authorization",
                    f"{label} takes an object identifier: test BOLA/IDOR "
                    "with another user's identifier.")
            if re.search(r"admin|internal|debug|actuator", path, re.I):
                add("authorization",
                    f"{label} looks privileged: verify role checks server-side.")
            if method in ("post", "put", "patch"):
                add("injection",
                    f"{label} accepts a body: test mass assignment, type "
                    "confusion and injection in every field.")
            if "upload" in path.lower() or "multipart" in json.dumps(
                    operation.get("requestBody") or {}):
                add("abuse",
                    f"{label} accepts uploads: test extension, content-type, "
                    "size and stored-file execution controls.")
            if operation.get("deprecated"):
                add("data_exposure",
                    f"{label} is deprecated: confirm it is disabled, not "
                    "merely undocumented.")
    if not global_security:
        add("authentication",
            "No global security scheme is declared; verify each operation.")
    schemes = ((doc.get("components") or {}).get("securitySchemes")
               or doc.get("securityDefinitions") or {})
    for name, scheme in schemes.items():
        if isinstance(scheme, dict) and scheme.get("type") == "apiKey" \
                and scheme.get("in") == "query":
            add("data_exposure",
                f"API key scheme '{name}' travels in the query string and "
                "will leak into logs and referrers.")
    flat = [f"[{category}] {text}" for category, items in checklists.items()
            for text in items]
    return {
        "title": (doc.get("info") or {}).get("title", ""),
        "version": (doc.get("info") or {}).get("version", ""),
        "openapi": doc.get("openapi") or doc.get("swagger", ""),
        "servers": [s.get("url", "") for s in doc.get("servers") or []
                    if isinstance(s, dict)],
        "endpoints": endpoints,
        "checklists": checklists,
        "checks": flat,
        "summary": {
            "paths": len(paths), "endpoints": len(endpoints),
            "unauthenticated": sum(1 for e in endpoints
                                   if not e["auth_required"]),
            "deprecated": sum(1 for e in endpoints if e["deprecated"]),
            "checks": len(flat),
        },
    }


# --------------------------------------------------------------------------
# GraphQL analysis
# --------------------------------------------------------------------------

def graphql_introspection_query() -> str:
    """Return a standard full introspection query (send only if authorized)."""
    return (
        "query IntrospectionQuery { __schema { queryType { name } "
        "mutationType { name } subscriptionType { name } types { name kind "
        "description fields(includeDeprecated: true) { name description "
        "args { name type { name kind ofType { name kind } } } type { name "
        "kind ofType { name kind ofType { name kind } } } isDeprecated "
        "deprecationReason } inputFields { name type { name kind } } "
        "enumValues(includeDeprecated: true) { name } possibleTypes { name } "
        "} directives { name locations args { name } } } }"
    )


_SENSITIVE_FIELD = re.compile(
    r"password|secret|token|api_?key|private|ssn|salary|admin|internal|"
    r"debug|reset|otp|credit|card", re.IGNORECASE)


def _type_name(type_ref) -> str:
    seen = 0
    while isinstance(type_ref, dict) and seen < 8:
        if type_ref.get("name"):
            return type_ref["name"]
        type_ref = type_ref.get("ofType")
        seen += 1
    return ""


def analyze_graphql_introspection(document) -> dict:
    """Summarize a GraphQL introspection response into surface and checks."""
    doc = _as_document(document)
    schema = doc.get("data", doc)
    if isinstance(schema, dict):
        schema = schema.get("__schema", schema)
    if not isinstance(schema, dict) or "types" not in schema:
        raise ValueError("No __schema.types found in the document.")
    types = [t for t in schema.get("types") or [] if isinstance(t, dict)]
    by_name = {t.get("name"): t for t in types}

    def root_fields(root_key: str) -> list[dict]:
        root = schema.get(root_key) or {}
        type_def = by_name.get(root.get("name")) or {}
        fields = []
        for field in type_def.get("fields") or []:
            fields.append({
                "name": field.get("name", ""),
                "type": _type_name(field.get("type")),
                "args": [a.get("name", "") for a in field.get("args") or []],
                "deprecated": bool(field.get("isDeprecated")),
            })
        return fields

    queries = root_fields("queryType")
    mutations = root_fields("mutationType")
    subscriptions = root_fields("subscriptionType")
    object_types = [t["name"] for t in types
                    if t.get("kind") == "OBJECT"
                    and not str(t.get("name", "")).startswith("__")]
    sensitive = []
    for type_def in types:
        for field in type_def.get("fields") or []:
            if _SENSITIVE_FIELD.search(field.get("name", "")):
                sensitive.append(f"{type_def.get('name')}.{field.get('name')}")
    checklists: dict[str, list[str]] = {
        "authentication": [
            "Repeat introspection and each query without a token; "
            "introspection itself should be disabled in production."],
        "authorization": [], "abuse": [], "data_exposure": [],
    }
    for field in queries + mutations:
        if any(_ID_PARAM.search(arg) for arg in field["args"]):
            checklists["authorization"].append(
                f"Field '{field['name']}' takes an identifier argument: "
                "test object-level authorization with another user's id.")
        if _SENSITIVE_FIELD.search(field["name"]):
            checklists["data_exposure"].append(
                f"Field '{field['name']}' sounds sensitive: verify who may "
                "call it and what it returns.")
    if mutations:
        checklists["abuse"].append(
            "Test mutations for CSRF (form-encoded POST), batching and "
            "alias-based rate-limit bypass.")
    checklists["abuse"].append(
        "Probe query depth/complexity limits and field-suggestion error "
        "messages that leak schema details.")
    if sensitive:
        checklists["data_exposure"].append(
            "Sensitive-looking fields present: " + ", ".join(sensitive[:10]))
    flat = [f"[{c}] {t}" for c, items in checklists.items() for t in items]
    return {
        "query_type": (schema.get("queryType") or {}).get("name", ""),
        "mutation_type": (schema.get("mutationType") or {}).get("name", ""),
        "types": object_types,
        "queries": queries, "mutations": mutations,
        "subscriptions": subscriptions,
        "sensitive_fields": sensitive,
        "directives": [d.get("name", "") for d in schema.get("directives") or []
                       if isinstance(d, dict)],
        "checklists": checklists, "checks": flat,
        "summary": {"types": len(object_types), "queries": len(queries),
                    "mutations": len(mutations),
                    "subscriptions": len(subscriptions),
                    "sensitive_fields": len(sensitive), "checks": len(flat)},
    }
