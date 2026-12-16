"""Read-only collector: GET requests against the LiteLLM proxy.

Collects evidence and sanitizes it (no tokens, no provider keys) for the engine. A block
counts as read only when the answer is HTTP 200 with complete JSON of the expected shape.
Anything else leaves the block as None with the reason in ev["errors"], so the controls
that depend on it come out as not verified instead of passing on empty data.

Redirects are never followed: urllib would forward the Authorization header, and this
tool carries a proxy_admin key.
"""

import datetime as dt
import hashlib
import http.client
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import namedtuple

from . import SCHEMA, USER_AGENT
from .controls import version_key
from .text import plural

Response = namedtuple("Response", "status data text truncated location retry_after")

MAX_BODY = 20_000_000
PAGE_SIZE = 100
ADDRESS_TIMEOUT = 5.0
RETRY_STATUS = (429, 502, 503, 504)
MAX_RETRY_WAIT = 30.0
UNKNOWN_KEY = "sk-litellm-audit-nonexistent-key-0000"

# api_key values that are not secrets (local backends usually accept any value).
PLACEHOLDER_KEYS = {"none", "null", "dummy", "fake", "fake-key", "sk-fake", "sk-1234", "empty", "no-key",
                    "not-needed", "x", "-", "changeme"}


class CollectionError(SystemExit):
    """The audit could not run (connection, credentials, redirect or not a LiteLLM API).

    Subclasses SystemExit so that, if uncaught, the process exits with code 2 and is not
    mistaken for code 1 (audit done, score below the threshold).
    """

    def __init__(self, message):
        super().__init__(2)
        self.message = message

    def __str__(self):
        return self.message


def _items(data, *keys):
    """List of items in a response, or None if it does not have the expected shape."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in keys:
            if isinstance(data.get(k), list):
                return data[k]
    return None


def _is_listing(r):
    return _items(r.data, "keys", "users", "teams", "data") is not None


def _is_openapi(r):
    return isinstance(r.data, dict) and ("openapi" in r.data or "paths" in r.data)


def _contains(*words):
    return lambda r: any(w in (r.text or "").lower() for w in words)


# What a 200 must contain to prove that the route itself answered, and not, for example,
# the login page of an authentication gateway placed in front of the proxy.
ANONYMOUS_ROUTES = {
    "/key/list": _is_listing, "/user/list": _is_listing, "/team/list": _is_listing,
    "/model/info": _is_listing, "/v1/models": _is_listing,
    "/openapi.json": _is_openapi, "/docs": _contains("swagger"), "/redoc": _contains("redoc"),
    "/metrics": _contains("# help ", "# type "),
}


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _retry_after(headers):
    try:
        return min(max(float(headers.get("Retry-After")), 0.0), MAX_RETRY_WAIT)
    except (AttributeError, TypeError, ValueError):
        return None


class Client:
    def __init__(self, base_url, key, timeout=20, insecure=False, retries=3, retry_wait=1.0, pause=0.05, trace=None):
        self.trace = trace  # called after every request with (path, page, credentials, response, ms, attempt)
        self.base = base_url.rstrip("/")
        self.key = key
        self.timeout = timeout
        self.insecure = insecure
        self.retries = retries
        self.retry_wait = retry_wait
        self.pause = pause
        self.ctx = ssl.create_default_context()
        if insecure:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.memory = {"good": None, "bad": []}
        plain, secure = _connections(self.memory)
        self.opener = urllib.request.build_opener(_NoRedirects, plain(), secure(context=self.ctx))
        self.version_header = None
        self.hsts = None  # the policy the audited host last sent, None while no answer carried one

    def get(self, path, params=None, auth=True, key=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        token = key if key is not None else (self.key if auth else None)
        if token:
            headers["Authorization"] = "Bearer " + token
        credentials = "no credentials" if not token else ("audit key" if token == self.key else "invented key")
        attempt = 0
        while True:
            start = time.monotonic()
            r = self._once(url, headers)
            if self.trace:
                self.trace(path, (params or {}).get("page"), credentials, r, int((time.monotonic() - start) * 1000), attempt)
            if r.status not in RETRY_STATUS or attempt >= self.retries:
                return r
            attempt += 1
            time.sleep(r.retry_after if r.retry_after is not None else self.retry_wait * 2 ** (attempt - 1))

    def _note_version(self, headers):
        v = headers.get("x-litellm-version") if headers else None
        if v and not self.version_header:
            self.version_header = v.strip()

    def _note_hsts(self, url, headers):
        # Only a policy received over TLS counts: a header added on the plain address is worthless.
        h = headers.get("Strict-Transport-Security") if headers and url.lower().startswith("https://") else None
        if h and self.hsts is None:
            self.hsts = h.strip()

    def _once(self, url, headers):
        req = urllib.request.Request(url, headers=headers, method="GET")
        location = retry_after = None
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                self._note_version(r.headers)
                self._note_hsts(url, r.headers)
                status, raw = r.status, r.read(MAX_BODY + 1)
        except urllib.error.HTTPError as e:
            status = e.code
            self._note_version(e.headers)
            self._note_hsts(url, e.headers)
            if e.headers:
                raw_loc = e.headers.get("Location")
                location = sanitize_url(raw_loc)[0] if raw_loc else None
                retry_after = _retry_after(e.headers)
            try:
                raw = e.read(100_000)
            except Exception:
                raw = b""
            finally:
                e.close()
        except Exception as e:
            return Response(None, None, "%s: %s" % (type(e).__name__, e), False, None, None)
        truncated = len(raw) > MAX_BODY
        text = raw[:MAX_BODY].decode("utf-8", "replace")
        data = None
        if not truncated:
            try:
                data = json.loads(text)
            except ValueError:
                data = None
        return Response(status, data, text, truncated, location, retry_after)


# ----------------------------------------------------------------- reading

def read_json(r, path):
    """(data, None) for a complete JSON answer with HTTP 200; (None, reason) otherwise."""
    if r.status is None:
        return None, "%s: no connection (%s)" % (path, r.text)
    if 300 <= r.status < 400:
        return None, "%s: HTTP %s, redirect to %s not followed" % (path, r.status, r.location or "?")
    if r.status != 200:
        return None, "%s: HTTP %s" % (path, r.status)
    if r.truncated:
        return None, "%s: response larger than %d MB, truncated" % (path, MAX_BODY // 1_000_000)
    if r.data is None:
        return None, "%s: response is not JSON" % path
    return r.data, None


def paginate(client, path, params, keys, max_items):
    """Read every page of a listing. Returns (items, None) or (None, reason) if it cannot be read in full."""
    items, page, seen, first = [], 1, set(), None
    too_many = "%s: more than %d items (--max-items); the listing would be incomplete" % (path, max_items)
    while True:
        r = client.get(path, dict(params, page=page, size=PAGE_SIZE, page_size=PAGE_SIZE))
        data, err = read_json(r, path)
        if err:
            return None, err if page == 1 else "%s at page %d; the listing would be incomplete" % (err, page)
        batch = _items(data, *keys)
        if batch is None:
            return None, "%s: unexpected response shape" % path
        total = data.get("total_pages") if isinstance(data, dict) else None
        if isinstance(total, int) and not isinstance(total, bool):
            items.extend(batch)
            if len(items) > max_items:
                return None, too_many
            if not batch or page >= total:
                return items, None
        else:
            # Without total_pages the listing ends at the first empty page; a page that
            # repeats an earlier one means the API ignores the page parameter.
            if not batch:
                return items, None
            mark = hashlib.sha256(json.dumps(batch, sort_keys=True, default=str).encode("utf-8")).digest()
            if mark in seen:
                if page == 2 and len(first) < PAGE_SIZE:
                    return items, None
                return None, ("%s ignores pagination (page %d repeats an earlier page); the listing would be "
                              "incomplete" % (path, page))
            seen.add(mark)
            first = first if first is not None else batch
            items.extend(batch)
            if len(items) > max_items:
                return None, too_many
        page += 1


def _read_list(client, ev, name, paths, keys, clean):
    """Read a non-paginated listing, trying alternative routes in order."""
    reasons = []
    for path in paths:
        data, reason = read_json(client.get(path), path)
        batch = _items(data, *keys) if reason is None else None
        if batch is not None:
            return [clean(x) for x in batch if isinstance(x, dict)]
        reasons.append(reason or "%s: unexpected response shape" % path)
    ev["errors"][name] = "; ".join(reasons)
    return None


# ----------------------------------------------------------------- sanitizing

def secret_state(value):
    """Classify an api_key without ever storing it."""
    if value in (None, ""):
        return "absent"
    v = str(value).strip()
    if v.startswith("os.environ/"):
        return "reference"
    if any(m in v for m in ("*", "...", "…", "•")):
        return "masked"
    if v.lower() in PLACEHOLDER_KEYS:
        return "placeholder"
    return "plaintext"


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12] if token else ""


def sanitize_url(url):
    """Remove user, password, query and fragment from a URL. Returns (url, changed)."""
    if not url:
        return url, False
    try:
        u = urllib.parse.urlsplit(str(url))
        host = u.hostname or ""
        netloc = "[%s]" % host if ":" in host else host
        if u.port:
            netloc += ":%d" % u.port
        clean = urllib.parse.urlunsplit((u.scheme, netloc, u.path, "", ""))
    except ValueError:
        return "(unparseable api_base)", True
    return clean, clean != str(url)


def _clean_key(k):
    meta = k.get("metadata") if isinstance(k.get("metadata"), dict) else {}
    return {
        "hash": token_hash(str(k.get("token") or "")),
        "key_alias": k.get("key_alias"),
        "key_name": k.get("key_name"),
        "expires": k.get("expires"),
        "max_budget": k.get("max_budget"),
        "budget_duration": k.get("budget_duration"),
        "spend": k.get("spend"),
        "rpm_limit": k.get("rpm_limit"),
        "tpm_limit": k.get("tpm_limit"),
        "max_parallel_requests": k.get("max_parallel_requests"),
        "models": k.get("models") or [],
        "team_id": k.get("team_id"),
        "user_id": k.get("user_id"),
        "created_at": k.get("created_at"),
        "created_by": k.get("created_by"),
        "last_active": k.get("last_active") or k.get("last_used_at") or meta.get("last_used_at"),
        "blocked": bool(k.get("blocked")),
        "allowed_routes": k.get("allowed_routes") or [],
    }


def _clean_user(u):
    return {
        "user_id": u.get("user_id"),
        "user_email": u.get("user_email"),
        "user_role": u.get("user_role"),
        "teams": u.get("teams") or [],
        "models": u.get("models") or [],
        "max_budget": u.get("max_budget"),
        "created_at": u.get("created_at"),
    }


def _clean_team(t):
    members = []
    for m in t.get("members_with_roles") or t.get("members") or []:
        members.append(m.get("user_id") or m.get("user_email") if isinstance(m, dict) else m)
    return {
        "team_id": t.get("team_id"),
        "team_alias": t.get("team_alias"),
        "models": t.get("models") or [],
        "max_budget": t.get("max_budget"),
        "tpm_limit": t.get("tpm_limit"),
        "rpm_limit": t.get("rpm_limit"),
        "max_parallel_requests": t.get("max_parallel_requests"),
        "members": [m for m in members if m],
        "blocked": bool(t.get("blocked")),
    }


def _clean_model(m):
    lp = m.get("litellm_params") or {}
    mi = m.get("model_info") or {}
    api_base, sanitized = sanitize_url(lp.get("api_base"))
    return {
        "model_name": m.get("model_name"),
        "underlying": lp.get("model"),
        "api_base": api_base,
        "api_base_sanitized": sanitized,
        "api_key_state": secret_state(lp.get("api_key")),
        "rpm": lp.get("rpm"),
        "tpm": lp.get("tpm"),
        "timeout": lp.get("timeout") or lp.get("stream_timeout"),
        "mode": mi.get("mode"),
        "max_input_tokens": mi.get("max_input_tokens"),
        "input_cost_per_token": mi.get("input_cost_per_token"),
        "output_cost_per_token": mi.get("output_cost_per_token"),
        "access_groups": mi.get("access_groups") or [],
        "id": mi.get("id"),
        # Fields a team may add to model_info to classify the model.
        "model_info_flags": {f: mi.get(f) for f in ("experimental", "unguarded", "uncensored", "tags")
                             if mi.get(f) not in (None, "", [])},
    }


def _clean_guardrail(g):
    lp = g.get("litellm_params") or {}
    return {
        "name": g.get("guardrail_name") or g.get("name"),
        "type": lp.get("guardrail") or g.get("guardrail"),
        "mode": lp.get("mode") or g.get("mode"),
        "default_on": bool(lp.get("default_on") or g.get("default_on")),
    }


# ----------------------------------------------------------------- probes

def _connect(host, port, timeout, memory=None):
    """Open a TCP connection within one overall time limit, however many addresses the host has.

    socket.create_connection gives each address the full timeout, and tries the same dead
    address first on every request, so an unreachable address (typically IPv6) delays every
    request by the whole timeout. Here each address gets at most ADDRESS_TIMEOUT seconds, and
    `memory` (shared by all the connections of a client) puts the address that worked first and
    the ones that failed last, so the delay is paid once.
    """
    deadline = time.monotonic() + timeout
    memory = memory if memory is not None else {"good": None, "bad": []}
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    infos.sort(key=lambda i: (i[4] in memory["bad"], i[4] != memory["good"]))
    tried = []
    for family, kind, proto, _, address in infos:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        s = socket.socket(family, kind, proto)
        s.settimeout(min(left, ADDRESS_TIMEOUT))
        try:
            s.connect(address)
        except OSError as e:
            tried.append("%s: %s" % (address[0], type(e).__name__))
            if address not in memory["bad"]:
                memory["bad"].append(address)
            s.close()
            continue
        memory["good"] = address
        if address in memory["bad"]:
            memory["bad"].remove(address)
        s.settimeout(timeout)
        return s
    raise TimeoutError("no address of %s answered on port %d (%s)" % (host, port, "; ".join(tried) or "none tried"))


def _connections(memory):
    """HTTP and HTTPS connection classes that open their TCP connection with _connect."""
    def create(address, timeout=None, source_address=None):
        return _connect(address[0], address[1], timeout, memory)

    class Plain(http.client.HTTPConnection):
        def __init__(self, *args, **kw):
            super().__init__(*args, **kw)
            self._create_connection = create

    class Secure(http.client.HTTPSConnection):
        def __init__(self, *args, **kw):
            super().__init__(*args, **kw)
            self._create_connection = create

    class PlainHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(Plain, req)

    class SecureHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(Secure, req, context=self._context)

    return PlainHandler, SecureHandler


def tls_info(base, timeout, verify=True, memory=None):
    u = urllib.parse.urlparse(base)
    res = {"scheme": u.scheme, "host": u.hostname}
    if u.scheme != "https":
        return res
    if not verify:
        res["skipped"] = "run with --insecure"
        return res
    proxy = urllib.request.getproxies().get("https")
    if proxy and not urllib.request.proxy_bypass(u.hostname):
        # Requests go through the proxy; a direct socket would see another path, or none.
        res["via_proxy"] = sanitize_url(proxy)[0]
        return res
    ctx = ssl.create_default_context()
    try:
        with _connect(u.hostname, u.port or 443, timeout, memory) as s:
            with ctx.wrap_socket(s, server_hostname=u.hostname) as ss:
                cert = ss.getpeercert()
                res["tls_version"] = ss.version()
        res["valid"] = True
        res["days_to_expiry"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400)
    except ssl.SSLCertVerificationError as e:
        res["valid"] = False
        res["error"] = str(e)
    except Exception as e:
        res["connection_error"] = "%s: %s" % (type(e).__name__, e)
    return res


def describe_tls(t):
    if t.get("scheme") != "https":
        return "TLS not used (the URL is %s)" % t.get("scheme")
    if t.get("skipped"):
        return "certificate not checked (%s)" % t["skipped"]
    if t.get("via_proxy"):
        return "certificate not checked (requests go through the proxy %s)" % t["via_proxy"]
    if t.get("valid") is False:
        return "certificate NOT valid: %s" % t.get("error", "")
    if t.get("connection_error"):
        return "certificate could not be inspected: %s" % t["connection_error"]
    return "certificate valid, %s, expires in %s days" % (t.get("tls_version"), t.get("days_to_expiry"))


def _probe(client, path, key=None):
    r = client.get(path, auth=False, key=key)
    looks_real = ANONYMOUS_ROUTES.get(path, _is_listing)
    return {"status": r.status, "content": bool(r.status == 200 and looks_real(r)), "location": r.location,
            "litellm": "litellm_" in (r.text or "").lower()}


def _title(text):
    m = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.S | re.I)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:80] if m else None


_PLAIN_REF = re.compile(r"""(?:href|src|action|formaction)\s*=\s*["']?(http://[^"'\s>]+)""", re.I)


def _plain_refs(html):
    """Absolute http:// addresses the login page itself asks the browser to load, in order, at most five.

    A page that only redirects is one thing; a page whose form posts or whose scripts load over http://
    is another, because the credentials themselves go in clear.
    """
    out = []
    for m in _PLAIN_REF.finditer(html or ""):
        url = m.group(1)
        if url not in out:
            out.append(url)
        if len(out) == 5:
            break
    return out


def _ui_probe(client):
    """What the UI serves without a session: only status, size and title, never the HTML.

    /ui/login/ is the address a browser lands on. LiteLLM answers /ui/login without the slash with
    a 307 to /ui/login/, so that answer is kept apart: it says how the app builds URLs, not what a
    page does.
    """
    r = client.get("/ui/", auth=False)
    login = client.get("/ui/login/", auth=False)
    slash = client.get("/ui/login", auth=False)
    return {"status": r.status, "location": r.location, "bytes": len(r.text or ""), "title": _title(r.text),
            "login_status": login.status, "login_location": login.location, "login_title": _title(login.text),
            "login_plain_refs": _plain_refs(login.text),
            "slash_status": slash.status, "slash_location": slash.location, "hsts": client.hsts}


def http_downgrade(base, ui):
    """(location, from_the_trailing_slash) when an https:// browser is sent to http://, else (None, False).

    Only an address a browser lands on counts as a page: /ui/ and the canonical /ui/login/. The
    redirect from /ui/login (no slash) is the same misconfiguration — the app does not see that it
    is behind TLS, so it writes an absolute http:// Location — but no page of the UI does it, so it
    is reported apart from a page that really answers over plain HTTP.
    """
    if not base.lower().startswith("https://"):
        return None, False
    for field in ("location", "login_location"):
        loc = (ui or {}).get(field) or ""
        if loc.lower().startswith("http://"):
            return loc, False
    loc = (ui or {}).get("slash_location") or ""
    return (loc, True) if loc.lower().startswith("http://") else (None, False)


def plain_end(client, url):
    """What the plain-HTTP address of a downgraded redirect answers. No credentials are sent.

    A browser that follows the redirect goes there, so this is what a user would get. Only the
    audited host is contacted: a redirect naming another host is recorded, never requested.
    """
    u = urllib.parse.urlsplit(url)
    host = (urllib.parse.urlsplit(client.base).hostname or "").lower()
    if (u.hostname or "").lower() != host:
        return {"url": url, "checked": False, "why": "another host (%s) is not contacted" % (u.hostname or "?")}
    plain = Client("http://" + (u.netloc or host), key=None, timeout=min(client.timeout, 10.0), retries=0,
                   insecure=client.insecure)
    path = u.path or "/"
    start = time.monotonic()
    r = plain.get(path, auth=False)
    if client.trace:  # the full URL, because this is the one request that is not https
        client.trace("http://%s%s" % (u.netloc or host, path), None, "no credentials", r,
                     int((time.monotonic() - start) * 1000), 0)
    text = r.text or ""
    return {"url": url, "checked": True, "status": r.status, "location": r.location, "bytes": len(text),
            "title": _title(text), "serves_content": bool(r.status == 200 and text.strip())}


def _detect_version(client, readiness):
    """LiteLLM version and where it came from. Some installations leave it out of /health/readiness."""
    def openapi():
        r = client.get("/openapi.json")
        info = r.data.get("info") if isinstance(r.data, dict) else None
        return info.get("version") if isinstance(info, dict) else None

    sources = [("/health/readiness", lambda: (readiness or {}).get("litellm_version")),
               ("/openapi.json (info.version)", openapi),
               ("x-litellm-version header", lambda: client.version_header)]
    discarded = []
    for source, read in sources:
        v = read()
        if not v:
            continue
        v = str(v).strip()
        if version_key(v) is not None and "." in v:
            return {"value": v, "source": source}
        discarded.append("%s returned «%s», which does not look like a LiteLLM version" % (source, v[:40]))
    return {"value": None, "source": None, "discarded": discarded}


def _complete_keys(client, listed, max_key_info):
    """Full key objects, asking /key/info for versions that only list hashes. Returns (keys, error, duplicates)."""
    full = [k for k in listed if isinstance(k, dict)]
    hashes = [k for k in listed if isinstance(k, str)]
    if len(hashes) > max_key_info:
        return None, ("/key/list only returns hashes and %d /key/info calls would be needed (limit %d, "
                      "--max-key-info)" % (len(hashes), max_key_info)), 0
    failed = 0
    for h in hashes:
        if client.pause:
            time.sleep(client.pause)
        data, _ = read_json(client.get("/key/info", {"key": h}), "/key/info")
        info = data.get("info") if isinstance(data, dict) else None
        if isinstance(info, dict):
            full.append(dict(info, token=info.get("token") or h))
        else:
            failed += 1
    if failed:
        return None, "/key/info failed for %d of %d keys; the inventory would be incomplete" % (failed, len(hashes)), 0
    unique, seen = [], set()
    for k in full:  # with include_team_keys a team key may be listed twice
        token = k.get("token")
        if token and token in seen:
            continue
        seen.add(token)
        unique.append(k)
    return unique, None, len(full) - len(unique)


# ----------------------------------------------------------------- collection

def collect(client, max_items=10000, max_key_info=500, anonymous_probes=True, origin=None, progress=None):
    step = progress or (lambda text: None)
    ev = {"meta": {"url": client.base, "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                   "tool": USER_AGENT, "schema": SCHEMA, "origin": origin},
          "errors": {}, "notices": {}}
    errors, notices = ev["errors"], ev["notices"]

    step("Connecting to %s" % client.base)
    r = client.get("/key/list", {"page": 1, "size": 1})
    if r.status is None:
        raise CollectionError("Cannot connect to %s: %s" % (client.base, r.text))
    if 300 <= r.status < 400:
        raise CollectionError("%s answers with a redirect (HTTP %s) to %s. It is not followed so the key is not "
                              "forwarded: use the final URL directly." % (client.base, r.status, r.location or "?"))
    if r.status in (401, 403):
        raise CollectionError("The key does not have administrator permissions (HTTP %s)." % r.status)
    _, err = read_json(r, "/key/list")
    if err:
        raise CollectionError("%s does not answer like a LiteLLM proxy (%s). If an authentication gateway sits in "
                              "front of it, audit the proxy's internal URL." % (client.base, err))

    data, err = read_json(client.get("/health/readiness", auth=False), "/health/readiness")
    if not isinstance(data, dict):
        data, err = read_json(client.get("/health/readiness"), "/health/readiness")
    ev["readiness"] = data if isinstance(data, dict) else None
    if ev["readiness"] is None:
        errors["readiness"] = err or "/health/readiness: unexpected response shape"

    if anonymous_probes:
        step("Probing routes without credentials")
        ev["anonymous"] = {path: _probe(client, path) for path in ANONYMOUS_ROUTES}
        ev["unknown_key"] = _probe(client, "/key/list", key=UNKNOWN_KEY)
        ui = _ui_probe(client)
        ui["http_downgrade"], ui["http_downgrade_trailing"] = http_downgrade(client.base, ui)
        if ui["http_downgrade"]:
            step("  → the UI sends browsers to %s; checking what that address answers" % ui["http_downgrade"])
            ui["plain"] = plain_end(client, ui["http_downgrade"])
        ev["ui"] = ui
    else:
        ev["anonymous"] = ev["unknown_key"] = ev["ui"] = None
    step("Checking the TLS certificate")
    ev["tls"] = tls_info(client.base, client.timeout, verify=not client.insecure, memory=client.memory)
    step("  → %s" % describe_tls(ev["tls"]))

    step("Reading keys")
    keys, err = paginate(client, "/key/list", {"return_full_object": "true", "include_team_keys": "true"},
                         ("keys", "data"), max_items)
    if err is None:
        keys, err, duplicates = _complete_keys(client, keys, max_key_info)
        if duplicates:
            notices["duplicate_keys"] = "%d %s listed twice; each is counted once" % (
                duplicates, "key" if duplicates == 1 else "keys")
    if err:
        errors["keys"] = err
    ev["keys"] = [_clean_key(k) for k in keys] if keys is not None else None
    step("  → %s" % (plural(len(ev["keys"]), "key", "keys") if ev["keys"] is not None else "keys NOT read: %s" % errors["keys"]))

    step("Reading users")
    users, err = paginate(client, "/user/list", {}, ("users", "data"), max_items)
    if err:
        errors["users"] = err
    ev["users"] = [_clean_user(u) for u in users if isinstance(u, dict)] if users is not None else None
    step("  → %s" % (plural(len(ev["users"]), "user", "users") if ev["users"] is not None else "users NOT read: %s" % errors["users"]))

    step("Reading teams, models, guardrails and callbacks")
    ev["teams"] = _read_list(client, ev, "teams", ["/team/list"], ("teams", "data"), _clean_team)
    ev["models"] = _read_list(client, ev, "models", ["/model/info", "/v2/model/info"], ("data",), _clean_model)
    ev["guardrails"] = _read_list(client, ev, "guardrails", ["/guardrails/list"], ("guardrails", "data"),
                                  _clean_guardrail)
    for name, one in (("teams", "team"), ("models", "model deployment"), ("guardrails", "guardrail")):
        step("  → %s" % (plural(len(ev[name]), one, one + "s") if ev[name] is not None
                         else "%s NOT read: %s" % (name, errors[name])))
    sanitized = [m["model_name"] for m in ev["models"] or [] if m.get("api_base_sanitized")]
    if sanitized:
        notices["api_base"] = ("Credentials or parameters were removed from the URL of %d %s: %s" % (
            len(sanitized), "deployment" if len(sanitized) == 1 else "deployments", ", ".join(map(str, sanitized[:8]))))

    data, err = read_json(client.get("/get/config/callbacks"), "/get/config/callbacks")
    if err is None and not (isinstance(data, dict) and isinstance(data.get("callbacks"), list)):
        err = "/get/config/callbacks: unexpected response shape (no «callbacks» list)"
    if err:
        ev["callbacks"] = None
        errors["callbacks"] = err
    else:
        alerts = data.get("alerts")
        names = []
        for c in data["callbacks"]:
            if isinstance(c, dict):
                cb_name = c.get("name") or c.get("callback_name")
                if cb_name is not None:
                    names.append(str(cb_name))
            elif c is not None:
                names.append(str(c))
        ev["callbacks"] = {"callbacks": names, "alerts": len(alerts) if isinstance(alerts, list) else None}

    step("  → callbacks %s" % ("read" if ev["callbacks"] is not None else "NOT read: %s" % errors["callbacks"]))
    # Last, so the x-litellm-version header may have arrived with any earlier response.
    ev["version"] = _detect_version(client, ev["readiness"])
    if not ev["version"]["value"]:
        errors["version"] = ("LiteLLM version not found in /health/readiness, /openapi.json or the "
                             "x-litellm-version header" + "".join("; " + d for d in ev["version"]["discarded"]))
    elif ev["version"]["source"] != "/health/readiness":
        notices["version"] = "The version was read from %s; /health/readiness does not include it." % ev["version"]["source"]
    if client.memory["bad"]:
        notices["unreachable_address"] = (
            "These addresses of the proxy did not answer and were skipped: %s. The audit used the others; if it is an "
            "IPv6 address, the proxy is probably not reachable over IPv6 from this network."
            % ", ".join(a[0] for a in client.memory["bad"]))
    return ev
