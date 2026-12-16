"""Checks for the controls whose source is the API.

Each function receives the context (evidence + configuration) and returns a result.
Texts, severities and thresholds live in catalog.json; this module only holds the
logic that decides whether the control passes.
"""

import datetime as dt
import fnmatch
import ipaddress
import re
import urllib.parse

from .text import plural

WILDCARDS = ("all-proxy-models", "all-team-models", "*")
LOCAL_PROVIDERS = ("ollama", "ollama_chat", "lm_studio", "llamafile", "hosted_vllm", "vllm")
INTERNAL_SUFFIXES = (".local", ".internal", ".svc", ".cluster.local", ".lan")
# LiteLLM logging integrations that send every request to a platform outside the proxy. Other callbacks
# (prometheus, budget or rate-limit hooks, custom handlers written as «module.instance») do not prove it.
LOG_CALLBACKS = frozenset((
    "langfuse", "langfuse_otel", "langfuse_v2", "langfuse_v3", "langsmith", "datadog", "datadog_llm_observability",
    "s3", "s3_v2", "gcs", "gcs_bucket", "gcs_pubsub", "azure_storage", "otel", "opentelemetry", "arize",
    "arize_phoenix", "braintrust", "lunary", "helicone", "logfire", "athina", "mlflow", "wandb", "weave", "opik",
    "galileo", "literalai", "humanloop", "dynamodb", "sqs", "generic_api", "supabase", "greenscale", "deepeval",
    "loki", "clickhouse", "splunk", "sentry", "new_relic", "posthog", "promptlayer", "traceloop", "agentops",
    "kafka", "kinesis"))
ADMIN_ROUTE_PREFIXES = ("/key/", "/user/", "/team/", "/model/new", "/model/delete", "/model/update", "/config/",
                        "/global/", "/guardrails/", "/credentials/")
CONTROLS = {}


def control(cid):
    def register(f):
        CONTROLS[cid] = f
        return f
    return register


# ----------------------------------------------------------------- results

def passed(detail="", **kw):
    return dict(state="pass", detail=detail, **kw)


def failed(detail, evidence=None, ratio=None, severity=None, title=None):
    return dict(state="fail", detail=detail, evidence=evidence or [], ratio=ratio, severity=severity, title=title)


def not_verified(reason):
    return dict(state="not_verified", detail=reason)


def not_applicable(reason):
    return dict(state="not_applicable", detail=reason)


# ----------------------------------------------------------------- helpers

def parse_date(v):
    """UTC datetime, or None if missing or unparseable (never raises)."""
    if v in (None, "") or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        if abs(v) > 1e11:  # milliseconds
            v = v / 1000.0
        try:
            return dt.datetime.fromtimestamp(v, dt.UTC)
        except (ValueError, OverflowError, OSError):
            return None
    s = str(v).replace("Z", "+00:00")
    for candidate in (s, s[:19]):
        try:
            d = dt.datetime.fromisoformat(candidate)
            return d if d.tzinfo else d.replace(tzinfo=dt.UTC)
        except ValueError:
            continue
    return None


def internal_host(host, cfg=None):
    cfg = cfg or {}
    if not host:
        return False
    host = host.lower()
    domains = tuple(d.strip().lstrip(".").lower() for d in (cfg.get("internal_domains") or []) if d and d.strip().lstrip("."))
    suffixes = INTERNAL_SUFFIXES + tuple("." + d for d in domains)
    if host == "localhost" or host in domains or host.endswith(suffixes):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        pass
    # A bare name (e.g. 'vllm') is usually an internal service, but that cannot be confirmed.
    return "." not in host and cfg.get("bare_hostnames_are_internal", True)


# PEP 440 subset: release, pre-release (a/b/rc), post-release and dev release; a local part (+…) is ignored.
_VERSION = re.compile(
    r"^\s*v?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>\d*))?"
    r"(?:[-_.]?(?:post|rev|r)[-_.]?(?P<post_n>\d*))?"
    r"(?:[-_.]?dev[-_.]?(?P<dev_n>\d*))?"
    r"(?:\+[0-9a-z.\-_]*)?\s*$", re.I)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def version_key(v):
    """Sortable key of a version, or None if it cannot be read as one.

    1.107.0rc1, 1.107.0.dev3 and 1.107.0.post1 are different releases from 1.107.0: an advisory for
    1.107.0 must not match them. Order: dev < a < b < rc < final < post, as in PEP 440.
    """
    m = _VERSION.match(str(v or ""))
    if not m:
        return None
    release = tuple(int(x) for x in m.group("release").split("."))
    while len(release) > 1 and release[-1] == 0:
        release = release[:-1]  # 1.107 == 1.107.0
    pre, post, dev = m.group("pre"), m.group("post_n"), m.group("dev_n")
    if pre:
        pre_key = (_PRE_RANK[pre.lower()], int(m.group("pre_n") or 0))
    elif dev is not None and post is None:
        pre_key = (-1, 0)  # 1.0.dev1 comes before 1.0a1
    else:
        pre_key = (3, 0)  # final release
    post_key = -1 if post is None else int(post or 0)
    dev_key = float("inf") if dev is None else int(dev or 0)
    return release, pre_key, post_key, dev_key


def _cmp(a, b):
    n = max(len(a[0]), len(b[0]))
    ka = (a[0] + (0,) * (n - len(a[0])),) + a[1:]
    kb = (b[0] + (0,) * (n - len(b[0])),) + b[1:]
    return (ka > kb) - (ka < kb)


def affected_by(version, advisories):
    """The advisory that covers the version, by exact version or by [from, to] range (both included); None otherwise.

    An unreadable version is never "not affected": callers must check version_key() first.
    """
    current = version_key(version)
    if current is None:
        return None
    for a in advisories:
        if a.get("version") is not None:
            other = version_key(a["version"])
            if other is not None and _cmp(current, other) == 0:
                return a
            continue
        low, high = version_key(a.get("from")), version_key(a.get("to"))
        if (low is None or _cmp(current, low) >= 0) and (high is None or _cmp(current, high) <= 0):
            return a
    return None


def matches(model, patterns):
    """First pattern equal to the alias or the underlying model (shell wildcards * and ? allowed)."""
    names = [str(model.get("model_name") or "").lower(), str(model.get("underlying") or "").lower()]
    for p in patterns:
        if any(fnmatch.fnmatchcase(n, str(p).lower()) for n in names if n):
            return p
    return None


def tokens(m):
    text = "%s %s" % (m.get("model_name") or "", m.get("underlying") or "")
    return set(t for t in re.split(r"[^a-z0-9]+", text.lower()) if t)


def flagged(m, *fields):
    info = m.get("model_info_flags") or {}
    if any(info.get(f) is True or str(info.get(f)).lower() == "true" for f in fields):
        return True
    tags = info.get("tags") or []
    return any(str(t).lower() in fields for t in (tags if isinstance(tags, list) else [tags]))


def classify(m, cfg):
    """Copy of the model with what the API tells about where it runs and how it is marked."""
    m = dict(m)
    base = m.get("api_base")
    if base:
        m["is_local"] = internal_host(urllib.parse.urlparse(str(base)).hostname, cfg)
    else:
        m["is_local"] = str(m.get("underlying") or "").split("/")[0].lower() in LOCAL_PROVIDERS
    words = tokens(m)
    m["experimental"] = flagged(m, "experimental") or bool(words & set(cfg.get("experimental_words") or []))
    m["unguarded"] = (flagged(m, "unguarded", "uncensored")
                      or bool(words & set(cfg.get("unguarded_words") or [])))
    m["context"] = m.get("max_input_tokens")
    return m


def sample(labels, n=12):
    labels = list(labels)
    out = labels[:n]
    if len(labels) > n:
        out.append("… and %d more" % (len(labels) - n))
    return out


def key_label(k):
    if k.get("key_alias") and k.get("key_name"):
        return "%s (%s)" % (k["key_alias"], k["key_name"])
    return k.get("key_alias") or k.get("key_name") or "(no alias) hash:%s" % k.get("hash", "")


def pct(n, total):
    return "%d of %d (%.0f %%)" % (n, total, 100.0 * n / total) if total else "0"


class Context:
    """View of the evidence for the controls. Never modifies the evidence it receives."""

    def __init__(self, ev, cfg, catalog=None, now=None):
        self.ev = ev
        self.cfg = cfg
        self.catalog = catalog or {}
        self.now = now or dt.datetime.now(dt.UTC)
        self.keys = ev.get("keys")
        self.active = [k for k in (self.keys or []) if not k.get("blocked") and not self.expired(k)]
        self.user_models_limit_keys = cfg.get("user_models_limit_keys", True)
        self.users = ev.get("users")
        self.users_by_id = {u.get("user_id"): u for u in (self.users or [])}
        self.teams = ev.get("teams")
        self.teams_by_id = {t.get("team_id"): t for t in (self.teams or [])}
        models = ev.get("models")
        self.models = None if models is None else [classify(m, cfg) for m in models]
        self.local = bool(self.models) and all(m["is_local"] for m in self.models)
        self.groups = {}
        for m in self.models or []:
            for g in m.get("access_groups") or []:
                self.groups.setdefault(g, set()).add(m.get("model_name"))
        self.admins = {u.get("user_id") for u in (self.users or []) if u.get("user_role") == "proxy_admin"}

    def expired(self, k):
        f = parse_date(k.get("expires"))
        return bool(f and f < self.now)

    def _user_models(self, k):
        """List that limits a personal key without models of its own; None if it does not limit it."""
        u = self.users_by_id.get(k.get("user_id"))
        mods = (u.get("models") or []) if u else []
        if "no-default-models" in mods:
            return []
        if not self.user_models_limit_keys or not mods or any(w in mods for w in WILDCARDS):
            return None
        return mods

    def expand(self, names):
        out = set()
        for x in names or []:
            out.add(x)
            out |= self.groups.get(x, set())
        return out

    def team_unrestricted(self, t):
        mods = t.get("models") or []
        return (not mods) or any(w in mods for w in ("all-proxy-models", "*"))

    def reach(self, k, model_name):
        """None if the key cannot use the model; 'explicit' or 'wildcard' depending on how it gets there."""
        kmods = k.get("models") or []
        k_wild = (not kmods) or any(w in kmods for w in WILDCARDS)
        team = self.teams_by_id.get(k.get("team_id")) if k.get("team_id") else None
        if team is not None:
            if team.get("blocked"):
                return None
            if not k_wild:
                # The key asks for it explicitly; the team must allow it.
                if model_name not in self.expand(kmods):
                    return None
                if self.team_unrestricted(team) or model_name in self.expand(team.get("models")):
                    return "explicit"
                return None
            if self.team_unrestricted(team):
                return "wildcard"
            return "explicit" if model_name in self.expand(team.get("models")) else None
        if k_wild:
            user_mods = self._user_models(k)
            if user_mods is None:
                return "wildcard"
            return "explicit" if model_name in self.expand(user_mods) else None
        return "explicit" if model_name in self.expand(kmods) else None

    def full_access(self, k):
        kmods = k.get("models") or []
        k_wild = (not kmods) or any(w in kmods for w in WILDCARDS)
        team = self.teams_by_id.get(k.get("team_id")) if k.get("team_id") else None
        if team is not None:
            if team.get("blocked"):
                return False
            return k_wild and self.team_unrestricted(team)
        return k_wild and self._user_models(k) is None

    def exposure(self, model_name):
        exp = {"explicit": [], "wildcard": []}
        for k in self.active:
            how = self.reach(k, model_name)
            if how:
                exp[how].append(k)
        return exp

    def teams_with_access(self, model_name):
        return [t for t in self.teams or []
                if not t.get("blocked") and (self.team_unrestricted(t) or model_name in self.expand(t.get("models")))]

    def compromised_advisories(self):
        block = self.catalog.get("compromised_versions") or {}
        return list(block.get("advisories") or []) + list(self.cfg.get("extra_compromised_versions") or [])


NAMES = {"keys": "the keys", "users": "the users", "teams": "the teams", "models": "the models"}
# Having no teams is a finding in itself; no keys, users or models leaves the control without a basis.
MAY_BE_EMPTY = {"teams"}


def litellm_version(ev):
    """(version, source) of LiteLLM."""
    v = ev.get("version") or {}
    if v.get("value"):
        return v["value"], v.get("source")
    r = ev.get("readiness") or {}
    return (r.get("litellm_version"), "/health/readiness") if r.get("litellm_version") else (None, None)


def requires(ctx, *parts):
    for p in parts:
        value = getattr(ctx, p)
        if value is None:
            return not_verified("Could not read %s from the API (%s)." % (NAMES[p], ctx.ev["errors"].get(p, "no data")))
        if not value and p not in MAY_BE_EMPTY:
            return not_verified("The API returned none of %s: without an inventory this cannot be evaluated." % NAMES[p])
    return None


# ----------------------------------------------------------------- D1

@control("D1.01")
def compromised_version(ctx):
    ver, source = litellm_version(ctx.ev)
    if not ver:
        return not_verified("The LiteLLM version could not be read (%s). If /openapi.json was closed to satisfy "
                            "D2.04, reopen it for the audit: this control takes precedence."
                            % ctx.ev["errors"].get("version", "/health/readiness does not include it"))
    clean = str(ver).split("+")[0].strip()
    if version_key(clean) is None:
        # Never conclude "not compromised" from a version that cannot be compared.
        return not_verified("The LiteLLM version «%s» (read from %s) cannot be compared with the advisories."
                            % (clean[:40], source))
    advisories = ctx.compromised_advisories()
    if not advisories:
        return not_verified("There is no list of compromised versions (compromised_versions in the catalog).")
    a = affected_by(clean, advisories)
    if a:
        affected = a.get("version") or "%s – %s" % (a.get("from") or "…", a.get("to") or "…")
        return failed("Version %s is running, covered by the advisory for %s (%s). The host must be considered "
                      "compromised." % (clean, affected, a.get("reason") or "no reason recorded"),
                      [clean] + ([a["source"]] if a.get("source") else []),
                      title="Compromised version running: %s" % clean)
    updated = (ctx.catalog.get("compromised_versions") or {}).get("updated")
    age = list_age_days(updated, ctx.now.date())
    limit = ctx.cfg.get("compromised_list_max_age_days", 30)
    stale = (" The list is %d days old (more than %d): check the LiteLLM security advisories before relying on "
             "this result." % (age, limit)) if age is not None and age > limit else ""
    return passed("Version %s (read from %s) is not among the known compromised versions (list updated %s).%s"
                  % (clean, source, updated or "on an unrecorded date", stale))


def list_age_days(updated, today):
    """Days since the compromised-version list was last reviewed, or None if the date is missing or unreadable."""
    try:
        return (today - dt.date.fromisoformat(str(updated)[:10])).days
    except ValueError:
        return None


# ----------------------------------------------------------------- D2

def _anonymous(ctx):
    anon = ctx.ev.get("anonymous")
    if anon is None:
        return None, not_verified("Probes without credentials were disabled.")
    return anon, None


CLOSED = (400, 401, 403, 404, 405)      # asks for credentials, or does not exist
REJECTS_KEY = (400, 401, 403)           # the proxy evaluated the credential and rejected it
MANAGEMENT = ("/key/list", "/user/list", "/team/list")


def _exposure(anon, routes):
    """Split the routes into open ones and those that allow no conclusion.

    A 500 or a 302 does not prove that a route is closed, only that the probe was not
    evaluated; a 200 without the route's own content is usually a gateway login page.
    """
    open_routes, unclear = [], []
    for route in routes:
        probe = anon.get(route) or {}
        st = probe.get("status")
        if st == 200 and probe.get("content"):
            open_routes.append(route)
        elif st == 200:
            unclear.append("%s (HTTP 200 with other content, e.g. a gateway login page)" % route)
        elif st not in CLOSED:
            unclear.append("%s (%s)" % (route, "no answer" if st is None else "HTTP %s" % st))
    return open_routes, unclear


def _codes(anon, routes):
    return ", ".join(sorted({str((anon.get(r) or {}).get("status")) for r in routes}))


@control("D2.01")
def management_routes(ctx):
    anon, nv = _anonymous(ctx)
    if nv:
        return nv
    open_routes, unclear = _exposure(anon, MANAGEMENT)
    if open_routes:
        return failed("Management routes that return data without credentials.", open_routes)
    if unclear:
        return not_verified("Inconclusive: without credentials these management routes do not answer as "
                            "expected: %s." % ", ".join(unclear))
    return passed("Management routes answer HTTP %s without credentials." % _codes(anon, MANAGEMENT))


@control("D2.02")
def model_routes(ctx):
    anon, nv = _anonymous(ctx)
    if nv:
        return nv
    routes = ("/v1/models", "/model/info")
    open_routes, unclear = _exposure(anon, routes)
    if open_routes:
        return failed("Model routes that answer without credentials. As a precaution, no real generation request "
                      "was tried.", open_routes)
    if unclear:
        return not_verified("Inconclusive: model routes do not answer as expected without credentials: %s."
                            % ", ".join(unclear))
    return passed("Model routes require credentials.")


@control("D2.03")
def unknown_key(ctx):
    probe = ctx.ev.get("unknown_key")
    if not probe or probe.get("status") is None:
        return not_verified("Probe disabled or without an answer.")
    st = probe["status"]
    if st == 200 and probe.get("content"):
        return failed("A non-existent key was accepted by /key/list.")
    if st in REJECTS_KEY:
        return passed("A non-existent key is rejected (HTTP %s)." % st)
    return not_verified("Inconclusive: /key/list answered HTTP %s%s to a non-existent key. Only a 400, 401 or 403 "
                        "proves that the proxy rejected it." % (st, " with other content" if st == 200 else ""))


@control("D2.04")
def public_docs(ctx):
    anon, nv = _anonymous(ctx)
    if nv:
        return nv
    routes = ("/openapi.json", "/docs", "/redoc")
    open_routes, unclear = _exposure(anon, routes)
    if open_routes:
        return failed("Documentation reachable without credentials: %s." % ", ".join(open_routes), open_routes)
    if unclear:
        return not_verified("Inconclusive: the documentation does not answer as expected without credentials: %s."
                            % ", ".join(unclear))
    return passed("The documentation is not reachable without credentials.")


@control("D2.05")
def metrics(ctx):
    anon, nv = _anonymous(ctx)
    if nv:
        return nv
    open_routes, unclear = _exposure(anon, ("/metrics",))
    if open_routes:
        if (anon.get("/metrics") or {}).get("litellm"):
            return failed("/metrics returns LiteLLM metrics without credentials.", open_routes)
        return failed("/metrics returns metrics without credentials at the proxy URL; they are not LiteLLM's, so "
                      "another service may be published at the same address.", open_routes)
    if unclear:
        return not_verified("Inconclusive: /metrics does not answer as expected without credentials: %s."
                            % ", ".join(unclear))
    return passed("/metrics requires credentials or is disabled (HTTP %s)." % (anon.get("/metrics") or {}).get("status"))


@control("D2.06")
def admin_ui(ctx):
    """Is the admin UI published beyond where it is needed?

    From the internal network a responding UI is expected; from the Internet it is attack
    surface even if it only shows the login screen. The result therefore depends on where
    the audit runs (--origin). If the management API also answers without credentials,
    D2.01 counts it and this control only refers to it.
    """
    anon, nv = _anonymous(ctx)
    if nv:
        return nv
    ui = ctx.ev.get("ui") or {}
    st = ui.get("status")
    if st in (401, 403, 404, 405):
        return passed("The UI is not served without credentials from this vantage point (HTTP %s)." % st)
    if st != 200 and not (st is not None and 300 <= st < 400):
        return not_verified("The UI answered %s without credentials; it cannot be told whether it is published."
                            % (st if st is not None else "nothing"))
    title, n = ui.get("title"), ui.get("bytes") or 0
    size = ("%.0f KB" % (n / 1024.0)) if n >= 1024 else ("%d bytes" % n)
    what = ("The UI answers 200%s" % (" («%s», %s)" % (title, size) if title else "") if st == 200
            else "The UI answers %s towards %s" % (st, ui.get("location") or "?"))
    open_routes, unclear = _exposure(anon, MANAGEMENT)
    if open_routes:
        note = " The management API also answers without credentials (%s): see D2.01." % ", ".join(open_routes)
    elif unclear:
        # Only what was observed: a 5xx or a gateway page does not show that credentials are required.
        note = (" Whether the management API requires credentials could not be checked (%s), so it is not known "
                "whether a session is needed to reach the panel." % ", ".join(unclear))
    else:
        note = (" The management API requires credentials, so without a session only the login screen is "
                "reachable, not the panel.")
    origin = (ctx.ev.get("meta") or {}).get("origin")
    if origin == "external":
        return failed("%s from outside the internal network: the administration entry point is published on the "
                      "Internet.%s" % (what, note), [ctx.ev["meta"]["url"] + "/ui/"],
                      title="Admin UI reachable from the Internet")
    if origin == "internal":
        return passed("%s from the internal network, where it belongs.%s To rule out that it is also published "
                      "outside, repeat the audit with --origin external." % (what, note))
    return not_verified("%s, but it is not known where the audit runs from.%s Pass --origin internal or --origin "
                        "external to evaluate the exposure." % (what, note))


def _plain_end_note(plain):
    if plain is None:
        return "this evidence did not request that address; it was collected before the probe existed"
    if plain.get("checked") is False:
        return "it belongs to another host, so it was not requested"
    if plain.get("status") is None:
        return "nothing answers at that address, so a browser either fails there or is intercepted"
    loc = plain.get("location") or ""
    if loc.startswith("https://"):
        return "the plain address only answers a redirect back to %s, so no page is served in clear" % loc
    return "the plain address answers HTTP %s, which is not a page of the UI" % plain.get("status")


def _hsts_note(ui):
    h = ui.get("hsts")
    if h:
        return "Strict-Transport-Security covers the host («%s»), so a browser that has seen it upgrades that hop " \
               "before sending anything" % h
    if h is None:
        return "no answer of the host carries Strict-Transport-Security, so nothing upgrades that hop"
    return "it cannot be told whether a browser upgrades that hop"


def _downgrade(ui, downgrade):
    """The app builds absolute http:// URLs although the audit is on https: it does not see the proxy."""
    plain = ui.get("plain")
    if (plain or {}).get("serves_content"):
        return failed("The audit uses HTTPS, but the UI sends the browser to %s, which answers over plain HTTP "
                      "(HTTP %s, %d bytes%s): the login form and the session cookie would travel in clear. Pass "
                      "X-Forwarded-Proto: https from the reverse proxy and enable HSTS."
                      % (downgrade, plain.get("status"), plain.get("bytes") or 0,
                         ", «%s»" % plain["title"] if plain.get("title") else ""),
                      [downgrade], title="The UI sends users to plain HTTP")
    refs = ui.get("login_plain_refs") or []
    if refs:
        return failed("The audit uses HTTPS, but the login page asks the browser for %s over plain HTTP. The login "
                      "form and the session cookie would travel in clear. Pass X-Forwarded-Proto: https from the "
                      "reverse proxy and remove the absolute http:// addresses from the UI." % ", ".join(refs),
                      refs[:5], title="The login page loads content over plain HTTP")
    what = ("GET /ui/login without the trailing slash" if ui.get("http_downgrade_trailing")
            else "a page of the UI")
    return failed("The audit uses HTTPS and the page the browser ends on is https too, but the app builds absolute "
                  "http:// URLs: it writes %s for %s, and a browser that asks for that address follows the hop in "
                  "clear before the login page is served (%s). The page itself references no http:// address, so "
                  "no form post or asset goes in clear; %s. Pass X-Forwarded-Proto: https from the reverse proxy "
                  "so the app builds https:// links, and enable HSTS."
                  % (downgrade, what, _plain_end_note(plain), _hsts_note(ui)),
                  [downgrade], severity="medium", title="The UI writes http:// redirects")


def _certificate(t, cfg):
    """Result of the certificate check alone: pass, fail or not_verified."""
    if t.get("scheme") != "https":
        return not_verified("There is no TLS data for the audited URL.")
    if t.get("skipped"):
        return not_verified("Certificate not evaluated: %s." % t["skipped"])
    if t.get("via_proxy"):
        return not_verified("Requests go through the proxy %s; the server certificate is not inspected from here."
                            % t["via_proxy"])
    if t.get("valid") is False:
        return failed("The certificate is not valid: %s" % t.get("error", ""), title="Invalid TLS certificate")
    if "connection_error" in t or t.get("valid") is not True:
        return not_verified("The certificate could not be inspected: %s" % t.get("connection_error", "no data"))
    days = t.get("days_to_expiry")
    if days is not None and days < cfg.get("cert_warning_days", 21):
        return failed("The certificate expires in %d days." % days, severity="medium",
                      title="The TLS certificate expires soon")
    return passed("HTTPS with a valid certificate (%s, expires in %s days)." % (t.get("tls_version"), days))


# A failure without its own severity takes the catalog's, which for D2.07 is high.
_TLS_RANK = {"critical": 0, "high": 1, None: 1, "medium": 2, "low": 3, "info": 4}


@control("D2.07")
def tls(ctx):
    """TLS of the proxy as users reach it.

    The plain-HTTP and downgrade checks do not depend on the certificate, so --insecure or an
    outbound proxy (which leave the certificate unchecked) must not hide them. The opposite holds
    too: a downgrade must not hide a certificate problem, so both are reported and the more
    severe one sets the severity.
    """
    t = ctx.ev.get("tls") or {}
    if t.get("scheme") == "http":
        if internal_host(t.get("host"), ctx.cfg):
            return not_verified("The audit used HTTP against an internal host; the TLS users see cannot be evaluated "
                                "from here.")
        return failed("The proxy is served over plain HTTP: keys travel in clear.", [ctx.ev["meta"]["url"]])
    cert = _certificate(t, ctx.cfg)
    downgrade = (ctx.ev.get("ui") or {}).get("http_downgrade")
    if not downgrade:
        return cert
    down = _downgrade(ctx.ev.get("ui") or {}, downgrade)
    if cert["state"] != "fail":
        down["detail"] += " Certificate: %s" % cert["detail"]
        return down
    worst, other = sorted((down, cert), key=lambda r: _TLS_RANK.get(r["severity"], 1))
    return failed("%s Also: %s" % (worst["detail"], other["detail"]),
                  worst["evidence"] + [x for x in other["evidence"] if x not in worst["evidence"]],
                  severity=worst["severity"], title="%s; %s" % (worst["title"], other["title"].lower()))


# ----------------------------------------------------------------- D3

def _ratio(ctx, subset, ok, detail):
    n, total = len(subset), len(ctx.active)
    if not total:
        return not_applicable("There are no active keys.")
    if not n:
        return passed(ok)
    return failed(detail, sample(key_label(k) for k in subset), ratio=n / total)


def _from_team(ctx, k, field):
    t = ctx.teams_by_id.get(k.get("team_id"))
    return bool(t and t.get(field) not in (None, ""))


def _needs_teams_for_keys(ctx):
    if ctx.teams is None and any(k.get("team_id") for k in ctx.active):
        return requires(ctx, "teams")
    return None


def _needs_users_for_access(ctx):
    if ctx.user_models_limit_keys and ctx.users is None:
        for k in ctx.active:
            kmods = k.get("models") or []
            k_wild = (not kmods) or any(w in kmods for w in WILDCARDS)
            if not k.get("team_id") and k.get("user_id") and k_wild:
                return requires(ctx, "users")
    return None


def _team_allowed(ctx, team_id, allowed):
    if not team_id:
        return False
    if team_id in allowed:
        return True
    team = ctx.teams_by_id.get(team_id)
    return bool(team and team.get("team_alias") in allowed)


def _user_allowed(ctx, user_id, allowed):
    if not user_id:
        return False
    if user_id in allowed:
        return True
    user = ctx.users_by_id.get(user_id)
    return bool(user and user.get("user_email") in allowed)


@control("D3.01")
def expiry(ctx):
    nv = requires(ctx, "keys")
    if nv:
        return nv
    subset = [k for k in ctx.active if not k.get("expires")]
    return _ratio(ctx, subset, "Every active key has an expiry date.",
                  "Active keys without expiry: %s." % pct(len(subset), len(ctx.active)))


@control("D3.02")
def budget(ctx):
    nv = requires(ctx, "keys") or _needs_teams_for_keys(ctx)
    if nv:
        return nv
    # max_budget = 0 is a valid budget in LiteLLM: it blocks all spend.
    subset = [k for k in ctx.active if k.get("max_budget") in (None, "") and not _from_team(ctx, k, "max_budget")]
    return _ratio(ctx, subset, "Every key has its own or its team's budget.",
                  "Keys without their own or their team's budget: %s." % pct(len(subset), len(ctx.active)))


@control("D3.03")
def tpm(ctx):
    nv = requires(ctx, "keys") or _needs_teams_for_keys(ctx)
    if nv:
        return nv
    subset = [k for k in ctx.active if k.get("tpm_limit") in (None, "") and not _from_team(ctx, k, "tpm_limit")]
    return _ratio(ctx, subset, "Every key has its own or its team's TPM limit.",
                  "Keys without their own or their team's TPM limit: %s." % pct(len(subset), len(ctx.active)))


@control("D3.04")
def parallel(ctx):
    nv = requires(ctx, "keys") or _needs_teams_for_keys(ctx)
    if nv:
        return nv
    subset = [k for k in ctx.active if k.get("max_parallel_requests") in (None, "")
              and not _from_team(ctx, k, "max_parallel_requests")]
    return _ratio(ctx, subset, "Every key has a parallel request limit.",
                  "Keys without a parallel request limit: %s." % pct(len(subset), len(ctx.active)))


@control("D3.05")
def wildcard_access(ctx):
    nv = requires(ctx, "keys", "teams") or _needs_users_for_access(ctx)
    if nv:
        return nv
    subset = [k for k in ctx.active if ctx.full_access(k)]
    return _ratio(ctx, subset, "No key has full access through a wildcard.",
                  "Keys with access to every model of the proxy, present and future: %s."
                  % pct(len(subset), len(ctx.active)))


@control("D3.06")
def owner(ctx):
    nv = requires(ctx, "keys")
    if nv:
        return nv
    subset = [k for k in ctx.active if not k.get("user_id") and not k.get("team_id")]
    return _ratio(ctx, subset, "Every key has an owner.", "Keys without user or team: %s." % pct(len(subset), len(ctx.active)))


@control("D3.07")
def alias(ctx):
    nv = requires(ctx, "keys")
    if nv:
        return nv
    subset = [k for k in ctx.active if not k.get("key_alias")]
    return _ratio(ctx, subset, "Every key has an alias.", "Keys without alias: %s." % pct(len(subset), len(ctx.active)))


@control("D3.08")
def unused(ctx):
    nv = requires(ctx, "keys")
    if nv:
        return nv
    if ctx.active and not any(parse_date(k.get("last_active")) or parse_date(k.get("created_at")) for k in ctx.active):
        return not_verified("The API returns neither the last-use date nor the creation date of the keys.")
    days = ctx.cfg.get("unused_days", 90)
    subset, unknown = [], []
    for k in ctx.active:
        created = parse_date(k.get("created_at"))
        last = parse_date(k.get("last_active"))
        if last:
            if (ctx.now - last).days > days:
                subset.append(k)
        elif created and (ctx.now - created).days > days:
            # Without a last-use date, only a recorded spend of 0 shows the key was never used.
            if k.get("spend") in (None, ""):
                unknown.append(k)
            elif not k["spend"]:
                subset.append(k)
    if unknown and len(unknown) == len(ctx.active):
        return not_verified("The API returns neither the last-use date nor the spend of the keys.")
    note = (" %s without last-use date or spend could not be evaluated."
            % plural(len(unknown), "old key", "old keys")) if unknown else ""
    return _ratio(ctx, subset, "No key has been unused for more than %d days.%s" % (days, note),
                  "Keys unused for more than %d days: %s.%s" % (days, pct(len(subset), len(ctx.active)), note))


@control("D3.09")
def rotation(ctx):
    nv = requires(ctx, "keys")
    if nv:
        return nv
    if not any(k.get("created_at") for k in ctx.active):
        return not_verified("The API does not return the creation date of the keys.")
    days = ctx.cfg.get("rotation_days", 180)
    subset = [k for k in ctx.active if parse_date(k.get("created_at")) and not k.get("expires")
              and (ctx.now - parse_date(k.get("created_at"))).days > days]
    return _ratio(ctx, subset, "No key older than %d days lacks an expiry date." % days,
                  "Keys older than %d days without expiry: %s." % (days, pct(len(subset), len(ctx.active))))


@control("D3.10")
def expired_keys(ctx):
    nv = requires(ctx, "keys")
    if nv:
        return nv
    subset = [k for k in ctx.keys if ctx.expired(k)]
    if subset:
        text = "1 expired key is still stored." if len(subset) == 1 else "%d expired keys are still stored." % len(subset)
        return failed(text, sample(key_label(k) for k in subset))
    return passed("No expired keys are stored.")


def _is_admin_route(route):
    r = str(route or "").lower()
    return "management" in r or "admin" in r or r.startswith(ADMIN_ROUTE_PREFIXES)


@control("D3.11")
def admin_keys(ctx):
    nv = requires(ctx, "keys", "users")
    if nv:
        return nv
    admin = [k for k in ctx.active if k.get("user_id") in ctx.admins]
    routes = [k for k in ctx.active if k.get("user_id") not in ctx.admins and any(
        _is_admin_route(r) for r in k.get("allowed_routes") or [])]
    if not ctx.admins and not routes:
        return not_verified("/user/list shows no proxy_admin: administrator keys cannot be identified.")
    per_admin = {}
    for k in admin:
        per_admin.setdefault(k.get("user_id"), []).append(k)
    limit = ctx.cfg.get("max_keys_per_admin", 2)
    problems = ["%s has %d active keys with administration privileges" % (uid, len(ks))
                for uid, ks in per_admin.items() if len(ks) > limit]
    problems += ["Administration key without expiry: %s" % key_label(k) for k in admin if not k.get("expires")]
    problems += ["Key with management routes: %s" % key_label(k) for k in routes]
    if problems:
        return failed("%s belong to administrators; review their number, expiry and use."
                      % plural(len(admin), "active key", "active keys"), sample(problems))
    return passed("%s, with expiry and within the per-administrator limit."
                  % plural(len(admin), "administration key", "administration keys"))


@control("D3.14")
def team_key_models(ctx):
    nv = requires(ctx, "keys", "teams")
    if nv:
        return nv
    team_keys = [k for k in ctx.active if k.get("team_id")]
    if not team_keys:
        return not_applicable("There are no team keys.")
    subset = [k for k in team_keys if not k.get("models") or any(w in k["models"] for w in WILDCARDS)]
    if not subset:
        return passed("Every team key has an explicit model list.")
    return failed("Team keys that inherit every model of their team: %s." % pct(len(subset), len(team_keys)),
                  sample(key_label(k) for k in subset), ratio=len(subset) / len(team_keys))


# ----------------------------------------------------------------- D4

@control("D4.01")
def admins(ctx):
    nv = requires(ctx, "users")
    if nv:
        return nv
    n, total = len(ctx.admins), len(ctx.users)
    if n == 0:
        return not_verified("/user/list shows no proxy_admin: the proxy is probably managed with the master key, "
                            "which is not a user. How many people know it cannot be told from the API.")
    limit = ctx.cfg.get("max_admins", 3)
    names = [ctx.users_by_id[a].get("user_email") or a for a in ctx.admins]
    if n > limit:
        return failed("%d administrators (proxy_admin) out of %d users; the recommended maximum is %d."
                      % (n, total, limit), sample(names), severity="high" if n > 3 * limit else None)
    return passed("%s." % plural(n, "administrator", "administrators"))


@control("D4.02")
def viewers(ctx):
    nv = requires(ctx, "users")
    if nv:
        return nv
    found = [u for u in ctx.users if u.get("user_role") == "proxy_admin_viewer"]
    if len(ctx.admins) > 2 and not found:
        return failed("There are %d administrators and no proxy_admin_viewer: someone probably has write permissions "
                      "while only needing to read." % len(ctx.admins))
    return passed("%s with a read-only role." % plural(len(found), "user", "users"))


@control("D4.03")
def users_in_teams(ctx):
    nv = requires(ctx, "users")
    if nv:
        return nv
    regular = [u for u in ctx.users if u.get("user_role") != "proxy_admin"]
    if not regular:
        return not_applicable("There are only administrators.")
    subset = [u for u in regular if not u.get("teams")]
    if subset:
        return failed("Users without a team: %s." % pct(len(subset), len(regular)),
                      sample(u.get("user_email") or u.get("user_id") for u in subset))
    return passed("Every user belongs to a team.")


def _teams_without(ctx, field, ok, text):
    nv = requires(ctx, "teams")
    if nv:
        return nv
    if not ctx.teams:
        return failed("No teams are defined: governance is done key by key.", title="No teams defined")
    subset = [t for t in ctx.teams if t.get(field) in (None, "")]
    if subset:
        return failed("%s: %s." % (text, pct(len(subset), len(ctx.teams))),
                      sample(t.get("team_alias") or t.get("team_id") for t in subset))
    return passed(ok)


@control("D4.04")
def team_budget(ctx):
    return _teams_without(ctx, "max_budget", "Every team has a budget.", "Teams without a budget")


@control("D4.05")
def team_tpm(ctx):
    return _teams_without(ctx, "tpm_limit", "Every team has a TPM limit.", "Teams without a TPM limit")


@control("D4.06")
def team_models(ctx):
    nv = requires(ctx, "teams")
    if nv:
        return nv
    if not ctx.teams:
        return not_applicable("There are no teams.")
    subset = [t for t in ctx.teams if ctx.team_unrestricted(t)]
    if subset:
        return failed("Teams with access to every model: %s." % pct(len(subset), len(ctx.teams)),
                      sample(t.get("team_alias") or t.get("team_id") for t in subset))
    return passed("Every team has an explicit model list.")


@control("D4.07")
def empty_teams(ctx):
    nv = requires(ctx, "teams")
    if nv:
        return nv
    if not ctx.teams:
        return not_applicable("There are no teams.")
    subset = [t for t in ctx.teams if not t.get("members")]
    if subset:
        with_keys = {k.get("team_id") for k in ctx.active}
        labels = ["%s%s" % (t.get("team_alias") or t.get("team_id"),
                            " (with active keys)" if t.get("team_id") in with_keys else "") for t in subset]
        return failed("Teams without members: %d." % len(subset), sample(labels))
    return passed("Every team has members.")


@control("D4.10")
def key_creators(ctx):
    nv = requires(ctx, "keys", "users")
    if nv:
        return nv
    known = [k for k in ctx.active if k.get("created_by")]
    if not known:
        return not_verified("The API does not return who created each key (created_by).")
    subset = [k for k in known if k["created_by"] not in ctx.admins]
    if subset:
        return failed("Keys created by users who are not administrators: %s." % pct(len(subset), len(known)),
                      sample("%s, created by %s" % (key_label(k), k["created_by"]) for k in subset))
    return passed("Every key with a known creator was created by an administrator.")


@control("D4.11")
def team_names(ctx):
    nv = requires(ctx, "teams")
    if nv:
        return nv
    pattern = ctx.cfg.get("team_name_pattern")
    if not pattern or not ctx.teams:
        return not_applicable("No naming pattern defined, or no teams.")
    subset = [t for t in ctx.teams if not re.match(pattern, str(t.get("team_alias") or ""))]
    if subset:
        return failed("Teams whose name does not follow the convention %s: %d." % (pattern, len(subset)),
                      sample(t.get("team_alias") or "(no name) %s" % t.get("team_id") for t in subset))
    return passed("Every team follows the naming convention.")


# ----------------------------------------------------------------- D5

@control("D5.01")
def plaintext_keys(ctx):
    nv = requires(ctx, "models")
    if nv:
        return nv
    subset = [m["model_name"] for m in ctx.models if m.get("api_key_state") == "plaintext"]
    if subset:
        return failed("The API returns full api_key values for these deployments.", sample(subset))
    if all(m.get("api_key_state") == "absent" for m in ctx.models):
        return passed("The API returns no api_key for any deployment, so none is exposed. It cannot show whether the "
                      "keys are stored as references.")
    return passed("No backend key is returned in clear.")


@control("D5.02")
def plain_http_backends(ctx):
    nv = requires(ctx, "models")
    if nv:
        return nv
    subset = []
    for m in ctx.models:
        base = str(m.get("api_base") or "")
        if base.lower().startswith("http://") and not internal_host(urllib.parse.urlparse(base).hostname, ctx.cfg):
            subset.append("%s → %s" % (m["model_name"], base))
    if subset:
        return failed("External backends reached over plain HTTP.", sample(subset))
    return passed("No external backend is reached over plain HTTP (internal ones are not considered).")


def _reported_by_none(ctx, *fields):
    """Caveat for when no deployment at all reports the fields: unset, or not returned by this LiteLLM version."""
    if any(m.get(f) not in (None, "") for m in ctx.models for f in fields):
        return ""
    return (" None of the deployments reports %s; if they are set in the LiteLLM configuration, this version of the "
            "API does not return them, so check one deployment before treating this as a finding." % " or ".join(fields))


@control("D5.03")
def deployment_limits(ctx):
    nv = requires(ctx, "models")
    if nv:
        return nv
    subset = [m["model_name"] for m in ctx.models if m.get("rpm") in (None, "") and m.get("tpm") in (None, "")]
    if subset:
        return failed("Deployments without rpm or tpm: %s.%s" % (
            pct(len(subset), len(ctx.models)), _reported_by_none(ctx, "rpm", "tpm")), sample(subset),
            ratio=len(subset) / len(ctx.models))
    return passed("Every deployment has a capacity limit (rpm or tpm).")


@control("D5.05")
def approved_inventory(ctx):
    nv = requires(ctx, "models")
    if nv:
        return nv
    approved = ctx.cfg.get("approved_models") or []
    if not approved:
        return not_verified("The API shows which models exist, not which are approved: define approved_models in "
                            "the configuration to evaluate it.")
    subset = ["%s (%s)" % (m["model_name"], m.get("underlying")) for m in ctx.models if not matches(m, approved)]
    if subset:
        return failed("Models that are not in the approved inventory.", sample(subset))
    return passed("Every model is in the approved inventory.")


def real_type(m):
    mode = str(m.get("mode") or "").lower()
    underlying = str(m.get("underlying") or "").lower()
    if mode == "audio_transcription" or "whisper" in underlying:
        return "stt"
    if mode == "audio_speech" or any(x in underlying for x in ("kokoro", "piper", "xtts", "bark")):
        return "tts"
    if mode == "embedding" or any(x in underlying for x in ("bge", "embed", "e5-")):
        return "embedding"
    return mode or None


def alias_type(name):
    n = str(name or "").lower()
    if "stt" in n or "transcri" in n or "speech-to-text" in n:
        return "stt"
    if "tts" in n or "text-to-speech" in n or "synthesis" in n:
        return "tts"
    if "embed" in n:
        return "embedding"
    return None


@control("D5.08")
def alias_matches_type(ctx):
    nv = requires(ctx, "models")
    if nv:
        return nv
    kinds = {"stt": "speech transcription", "tts": "speech synthesis", "embedding": "embeddings"}
    subset = []
    for m in ctx.models:
        claimed, actual = alias_type(m["model_name"]), real_type(m)
        if claimed in kinds and actual in kinds and claimed != actual:
            subset.append("«%s» points to %s, which is a %s model" % (m["model_name"], m.get("underlying"), kinds[actual]))
    if subset:
        return failed("Aliases that do not match the model type.", subset)
    return passed("Recognizable aliases match the model type.")


def experimental_models(ctx, include_unguarded):
    """Experimental models. Those that also lack guardrails have their own access control (D5.11)."""
    return [m for m in ctx.models or [] if m["experimental"] and (include_unguarded or not m["unguarded"])]


def _unguarded(ctx):
    return [m for m in ctx.models or [] if m["unguarded"]]


HOW_DETECTED = (" They are identified by a model_info field (experimental / unguarded or tags) or by words in the "
                "alias or the underlying model; mark any unidentified one in model_info.")


@control("D5.09")
def experimental_prefix(ctx):
    nv = requires(ctx, "models")
    if nv:
        return nv
    found = experimental_models(ctx, include_unguarded=True)
    if not found:
        return not_applicable("No experimental model was identified." + HOW_DETECTED)
    prefix = ctx.cfg.get("experimental_prefix", "exp-")
    subset = [m["model_name"] for m in found if not str(m["model_name"]).startswith(prefix)]
    if subset:
        return failed("Models identified as experimental whose alias lacks the prefix «%s»." % prefix, sample(subset))
    return passed("Every experimental model identified (%d) carries the prefix «%s»." % (len(found), prefix))


@control("D5.10")
def experimental_access(ctx):
    nv = requires(ctx, "models", "keys", "teams") or _needs_users_for_access(ctx)
    if nv:
        return nv
    found = experimental_models(ctx, include_unguarded=False)
    if not found:
        return not_applicable("No experimental model was identified." + HOW_DETECTED)
    allowed = set(ctx.cfg.get("experimental_teams") or [])
    subset = []
    for m in found:
        exp = ctx.exposure(m["model_name"])
        bad = list(exp["wildcard"])
        if allowed:
            bad += [k for k in exp["explicit"] if not _team_allowed(ctx, k.get("team_id"), allowed)]
        if bad:
            subset.append("%s: %s with unauthorized or wildcard access (%s)" % (
                m["model_name"], plural(len(bad), "key", "keys"), ", ".join(key_label(k) for k in bad[:3])))
    if subset:
        return failed("Experimental models reachable outside the authorized teams.", subset)
    return passed("Experimental models are only reachable through an explicit grant.")


@control("D5.11")
def unguarded_access(ctx):
    nv = requires(ctx, "models", "keys", "teams") or _needs_users_for_access(ctx)
    if nv:
        return nv
    found = _unguarded(ctx)
    if not found:
        return not_applicable("No model without guardrails was identified." + HOW_DETECTED)
    max_days = ctx.cfg.get("unguarded_key_max_days", 30)
    allowed = set(ctx.cfg.get("unguarded_users") or [])
    subset = []
    for m in found:
        exp = ctx.exposure(m["model_name"])
        subset += ["%s: wildcard access from %s" % (m["model_name"], key_label(k)) for k in exp["wildcard"]]
        for k in exp["explicit"]:
            reasons = []
            if not k.get("user_id"):
                reasons.append("no named user")
            elif allowed and not _user_allowed(ctx, k["user_id"], allowed):
                reasons.append("user not authorized")
            expires = parse_date(k.get("expires"))
            if not expires:
                reasons.append("no expiry")
            elif (expires - ctx.now).days > max_days:
                reasons.append("expires in more than %d days" % max_days)
            if reasons:
                subset.append("%s: %s (%s)" % (m["model_name"], key_label(k), ", ".join(reasons)))
    if subset:
        return failed("Access to models without guardrails that is not personal and temporary.", sample(subset, 20))
    return passed("Models without guardrails are only reachable with personal, short-lived keys.")


@control("D5.12")
def long_context(ctx):
    nv = requires(ctx, "models", "keys", "teams") or _needs_users_for_access(ctx)
    if nv:
        return nv
    if not any(m.get("context") for m in ctx.models):
        return not_verified("The API reports the context of no model (max_input_tokens). Defining it in model_info "
                            "lets this control be evaluated.")
    threshold = ctx.cfg.get("long_context_threshold", 200000)
    allowed = set(ctx.cfg.get("long_context_teams") or [])
    long_models, subset = [], []
    for m in ctx.models:
        if m["unguarded"] or not m.get("context") or m["context"] < threshold:
            continue  # models without guardrails are covered by D5.11
        long_models.append(m["model_name"])
        exp = ctx.exposure(m["model_name"])
        general = list(exp["wildcard"])
        if allowed:
            general += [k for k in exp["explicit"] if not _team_allowed(ctx, k.get("team_id"), allowed)]
        if general:
            subset.append("%s (%s tokens): %s" % (m["model_name"], "{:,}".format(m["context"]),
                                                  plural(len(general), "general-access key", "general-access keys")))
    missing = [m["model_name"] for m in ctx.models if not m.get("context")]
    note = (" No context data in the API for: %s." % ", ".join(missing[:8])) if missing else ""
    if not long_models:
        return passed("No model declares a context of %d tokens or more.%s" % (threshold, note))
    if subset:
        return failed("Models with a context of %d tokens or more reachable for general access. If the real limit "
                      "is enforced by the inference server, record it as an exception.%s" % (threshold, note), subset)
    return passed("Long-context models are only granted explicitly.%s" % note)


@control("D5.13")
def internal_cost(ctx):
    nv = requires(ctx, "models")
    if nv:
        return nv
    local = [m for m in ctx.models if m["is_local"]]
    if not local:
        return not_applicable("No model runs on own infrastructure (according to its api_base).")
    subset = [m["model_name"] for m in local if m.get("input_cost_per_token") in (None, 0, "")
              and m.get("output_cost_per_token") in (None, 0, "")]
    if subset:
        return failed("Local models without an internal cost per token: %s." % pct(len(subset), len(local)),
                      sample(subset))
    return passed("Every local model has an internal cost.")


@control("D5.14")
def timeouts(ctx):
    nv = requires(ctx, "models")
    if nv:
        return nv
    subset = [m["model_name"] for m in ctx.models if m.get("timeout") in (None, "")]
    if subset:
        return failed("Deployments without a timeout: %s.%s" % (
            pct(len(subset), len(ctx.models)), _reported_by_none(ctx, "timeout")), sample(subset),
            ratio=len(subset) / len(ctx.models))
    return passed("Every deployment has a timeout.")


# ----------------------------------------------------------------- D6

def _guardrails(ctx):
    g = ctx.ev.get("guardrails")
    if g is None:
        return None, not_verified("/guardrails/list not available (%s)." % ctx.ev["errors"].get("guardrails", ""))
    return g, None


def _guardrails_matching(g, words):
    return [x["name"] for x in g if any(w in ("%s %s" % (x.get("name"), x.get("type"))).lower() for w in words)]


@control("D6.01")
def pii_guardrail(ctx):
    g, nv = _guardrails(ctx)
    if nv:
        return nv
    hits = _guardrails_matching(g, ("presidio", "pii", "secret", "mask"))
    if hits:
        return passed("Personal data or secrets guardrails: %s." % ", ".join(map(str, hits)))
    return failed("There is no personal data or secrets guardrail.")


@control("D6.02")
def injection_guardrail(ctx):
    g, nv = _guardrails(ctx)
    if nv:
        return nv
    hits = _guardrails_matching(g, ("injection", "jailbreak", "prompt_guard", "promptguard"))
    if hits:
        return passed("Prompt injection guardrails: %s." % ", ".join(map(str, hits)))
    return failed("There is no prompt injection guardrail.")


@control("D6.03")
def default_guardrails(ctx):
    g, nv = _guardrails(ctx)
    if nv:
        return nv
    if not g:
        return not_applicable("No guardrails are configured, so none can be on by default. The missing guardrails "
                              "are counted once, in D6.01 and D6.02.")
    on = [x["name"] for x in g if x.get("default_on")]
    if not on:
        return failed("No guardrail is on by default: they only apply when the request asks for them.",
                      sample(str(x["name"]) for x in g))
    return passed("Guardrails on by default: %s." % ", ".join(map(str, on)))


# ----------------------------------------------------------------- D7

@control("D7.01")
def external_logging(ctx):
    cb = ctx.ev.get("callbacks")
    if cb is None:
        return not_verified("/get/config/callbacks not available (%s)." % ctx.ev["errors"].get("callbacks", ""))
    names = [str(c) for c in cb["callbacks"]]
    if not names:
        return failed("There is no external log destination.")
    known = LOG_CALLBACKS | {n.strip().lower() for n in (ctx.cfg.get("log_callbacks") or []) if n.strip()}
    shipping = [n for n in names if n.strip().lower() in known]
    if shipping:
        return passed("Log destinations configured: %s. The API only shows that they exist, not that the destination "
                      "receives the logs." % ", ".join(shipping))
    custom = [n for n in names if "." in n]
    if custom:
        return not_verified("Callbacks configured, but none is a known log destination: %s. A custom handler may or "
                            "may not ship logs; if it does, add its name to «log_callbacks» in the configuration."
                            % ", ".join(names))
    return failed("Callbacks configured, but none is a recognized external log destination: %s. If one ships logs "
                  "externally, add its name to «log_callbacks» in the configuration." % ", ".join(names),
                  evidence=names)


@control("D7.02")
def alerting(ctx):
    cb = ctx.ev.get("callbacks")
    if cb is None:
        return not_verified("/get/config/callbacks not available (%s)." % ctx.ev["errors"].get("callbacks", ""))
    if cb.get("alerts") is None:
        return not_verified("/get/config/callbacks does not report alerts.")
    if cb["alerts"]:
        return passed("%s configured." % plural(cb["alerts"], "alerting channel", "alerting channels"))
    return failed("No alerting is configured.")


# ----------------------------------------------------------------- D9

@control("D9.06")
def database_up(ctx):
    r = ctx.ev.get("readiness")
    if not r:
        return not_verified("/health/readiness not available.")
    state = r.get("db")
    if state is None:
        return not_verified("/health/readiness does not report the database state.")
    if state != "connected":
        return failed("The database is reported as «%s»." % state)
    return passed("Database connected.")
