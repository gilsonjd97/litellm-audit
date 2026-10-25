#!/usr/bin/env python3
"""One-off, read-only diagnostic of the P7 points that a simulator cannot reproduce faithfully.

It writes nothing to the proxy and stores no keys, tokens or response bodies: for each
response it records the status, the useful headers and a few content markers (login
form? Swagger?), and for keys only the token hash. See VERIFY_P7.md.

Usage:
    export LITELLM_URL="https://litellm.example.com"
    export LITELLM_ADMIN_KEY="sk-..."            # or typed at the prompt
    python3 tools/verify_p7.py --origin internal  # writes p7_<date>_<origin>.json (0600)
"""

import argparse
import getpass
import hashlib
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, UTC

ANONYMOUS_ROUTES = ["/ui/", "/ui/login", "/docs", "/redoc", "/openapi.json", "/metrics",
                    "/key/list", "/user/list", "/team/list", "/v1/models", "/model/info", "/health/readiness"]
MAX_PAGES = 25


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def ssl_context(insecure):
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def request(base, path, key=None, timeout=20, ctx=None, accept=None, limit=2_000_000):
    req = urllib.request.Request(base + path)
    req.add_header("User-Agent", "litellm-audit-p7/2.0 (diagnostic, read-only)")
    if accept:
        req.add_header("Accept", accept)
    if key:
        req.add_header("Authorization", "Bearer " + key)
    opener = urllib.request.build_opener(NoRedirects, urllib.request.HTTPSHandler(context=ctx))
    start = time.time()
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read(limit + 1)
            status, headers = r.status, r.headers
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit + 1)
        finally:
            e.close()
        status, headers = e.code, e.headers
    except Exception as e:
        return {"status": None, "error": "%s: %s" % (type(e).__name__, e), "body": b"",
                "ms": int((time.time() - start) * 1000)}
    return {"status": status, "location": headers.get("Location"), "content_type": headers.get("Content-Type"),
            "bytes": len(body), "truncated": len(body) > limit, "ms": int((time.time() - start) * 1000), "body": body}


def markers(r):
    """Content signals, without keeping the content."""
    text = (r.get("body") or b"").decode("utf-8", "replace")
    low = text.lower()
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
    return {
        "title": re.sub(r"\s+", " ", title.group(1)).strip()[:80] if title else None,
        "html": "<html" in low or "<!doctype html" in low,
        "password_field": 'type="password"' in low or "type='password'" in low,
        "login_text": any(s in low for s in ("sign in", "log in", "login", "iniciar sesión")),
        "swagger": "swagger" in low or '"openapi"' in low or "redoc" in low,
        "mentions_litellm": "litellm" in low,
        "json": low.lstrip()[:1] in ("{", "["),
    }


def probe(base, path, **kw):
    r = request(base, path, **kw)
    out = {k: r.get(k) for k in ("status", "location", "content_type", "bytes", "ms", "truncated", "error")
           if r.get(k) is not None}
    if r.get("status") is not None:
        out["markers"] = markers(r)
    return out


def token_hash(token):
    return hashlib.sha256(str(token).encode("utf-8", "replace")).hexdigest()[:12]


def list_keys(base, key, timeout, ctx, team_keys):
    """Walk /key/list and summarize the raw inventory without exposing it."""
    rows, pages, error = [], 0, None
    for page in range(1, MAX_PAGES + 1):
        params = {"page": page, "size": 100, "page_size": 100, "return_full_object": "true"}
        if team_keys:
            params["include_team_keys"] = "true"
        r = request(base, "/key/list?" + urllib.parse.urlencode(params), key=key, timeout=timeout, ctx=ctx,
                    accept="application/json")
        pages = page
        if r.get("status") != 200:
            error = "HTTP %s" % r.get("status") if r.get("status") else r.get("error")
            break
        try:
            data = json.loads((r.get("body") or b"{}").decode("utf-8", "replace"))
        except ValueError:
            error = "/key/list did not answer JSON"
            break
        batch = data.get("keys") if isinstance(data, dict) else data
        if not isinstance(batch, list):
            error = "answer without a key list"
            break
        rows.extend(k for k in batch if isinstance(k, dict))
        if len(batch) < 100:
            break
    else:
        error = "inventory cut at %d pages (%d rows): the duplicate count is partial" % (MAX_PAGES, len(rows))

    seen, duplicates = {}, []
    for k in rows:
        h = token_hash(k.get("token") or k.get("api_key") or "")
        if h in seen:
            duplicates.append({"hash": h, "alias_hash": token_hash(k.get("key_alias") or ""),
                               "has_team": bool(k.get("team_id")), "blocked": bool(k.get("blocked"))})
        else:
            seen[h] = k
    summary = {"pages": pages, "rows": len(rows), "unique_tokens": len(seen), "duplicates": len(duplicates),
               "error": error, "duplicate_examples": duplicates[:5]}
    return summary, seen


def exposed_version(base, timeout, ctx):
    out = {}
    r = request(base, "/health/readiness", timeout=timeout, ctx=ctx)
    if r.get("status") == 200:
        try:
            data = json.loads((r.get("body") or b"{}").decode("utf-8", "replace"))
            out["readiness"] = {"status": 200, "keys": sorted(data) if isinstance(data, dict) else None,
                                "litellm_version": data.get("litellm_version") if isinstance(data, dict) else None}
        except ValueError:
            out["readiness"] = {"status": 200, "keys": None}
    else:
        out["readiness"] = {"status": r.get("status"), "error": r.get("error")}
    r = request(base, "/openapi.json", timeout=timeout, ctx=ctx, accept="application/json", limit=8_000_000)
    if r.get("status") == 200:
        try:
            data = json.loads((r.get("body") or b"{}").decode("utf-8", "replace"))
            info = data.get("info") if isinstance(data, dict) else None
            out["openapi"] = {"status": 200,
                              "documented_routes": len(data.get("paths") or {}) if isinstance(data, dict) else None,
                              "info_version": info.get("version") if isinstance(info, dict) else None,
                              "info_title": info.get("title") if isinstance(info, dict) else None}
        except ValueError as e:
            out["openapi"] = {"status": 200, "documented_routes": None, "bytes": r.get("bytes"),
                              "truncated": r.get("truncated"), "error": "invalid JSON: %s" % str(e)[:120]}
    else:
        out["openapi"] = {"status": r.get("status"), "error": r.get("error")}
    return out


def summarize(base, anonymous, with_teams, without_teams, team_only):
    lines = []
    ui = anonymous.get("/ui/") or {}
    if ui.get("status") == 200:
        lines.append("/ui/ answers 200 without credentials: the admin entry point is published from this vantage "
                     "point. litellm-audit judges it with --origin (pass from internal, fail from external).")
    elif ui.get("status") in (301, 302, 303, 307, 308):
        lines.append("/ui/ redirects (%s to %s): it is still published from here." % (ui.get("status"), ui.get("location")))
    elif ui.get("status") in (401, 403, 404):
        lines.append("/ui/ answers %s without credentials: D2.06 passes." % ui.get("status"))
    for path in ("/openapi.json", "/docs", "/redoc"):
        s = anonymous.get(path) or {}
        if s.get("status") == 200:
            lines.append("%s is public (200, %s): D2.04 fails." % (path, s.get("content_type")))
    if base.startswith("https://"):
        for label, s in sorted(anonymous.items()):
            location = (s or {}).get("location") or ""
            if location.startswith("http://"):
                lines.append("%s redirects to plain HTTP (%s) under HTTPS: the reverse proxy does not forward the "
                             "scheme (X-Forwarded-Proto); the session would travel in clear." % (label, location))
    if with_teams.get("duplicates"):
        lines.append("include_team_keys=true returns %d duplicate rows out of %d: the deduplication is needed."
                     % (with_teams["duplicates"], with_teams["rows"]))
    elif with_teams.get("rows"):
        lines.append("include_team_keys=true produced no duplicates here (%d rows, %d unique)."
                     % (with_teams["rows"], with_teams["unique_tokens"]))
    if with_teams.get("error") or without_teams.get("error"):
        lines.append("The full inventory could not be walked: %s" % (with_teams.get("error") or without_teams.get("error")))
    if team_only:
        lines.append("%d keys only appear when team keys are included." % team_only)
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="P7 diagnostic: admin UI, documentation and duplicate keys.",
        epilog="The key is read from LITELLM_ADMIN_KEY or asked for interactively; it is not accepted as an argument.")
    ap.add_argument("--url", default=os.environ.get("LITELLM_URL"))
    ap.add_argument("--output", default=None)
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--insecure", action="store_true", help="do not verify the certificate (diagnostic only)")
    ap.add_argument("--origin", default=None, help="label of the vantage point, e.g. 'internal' or 'external'")
    a = ap.parse_args(argv)
    if not a.url:
        ap.error("Missing --url or LITELLM_URL.")
    if not 1 <= a.timeout <= 600:
        ap.error("--timeout must be between 1 and 600 seconds.")
    key = os.environ.get("LITELLM_ADMIN_KEY") or getpass.getpass("Administrator key (not shown, not stored): ").strip()
    if not key:
        ap.error("No key was given.")

    base = a.url.rstrip("/")
    ctx = ssl_context(a.insecure)
    parts = urllib.parse.urlsplit(base)
    print("P7 diagnostic against %s://%s" % (parts.scheme, parts.netloc))

    anonymous = {path: probe(base, path, timeout=a.timeout, ctx=ctx) for path in ANONYMOUS_ROUTES}
    # A browser asks for HTML and an API client for JSON; proxies often answer them differently.
    for label, path, accept in (("/ui/ (Accept: text/html)", "/ui/", "text/html"),
                                ("/key/list (Accept: application/json)", "/key/list", "application/json"),
                                ("/docs (Accept: application/json)", "/docs", "application/json")):
        anonymous[label] = probe(base, path, timeout=a.timeout, ctx=ctx, accept=accept)

    print("  · inventory with include_team_keys=true")
    with_teams, unique_with = list_keys(base, key, a.timeout, ctx, True)
    print("  · inventory with include_team_keys=false")
    without_teams, unique_without = list_keys(base, key, a.timeout, ctx, False)
    team_only = len([h for h in unique_with if h not in unique_without])
    summary = summarize(base, anonymous, with_teams, without_teams, team_only)

    data = {
        "meta": {"date": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "url": base, "origin": a.origin,
                 "insecure": bool(a.insecure), "tool": "verify-p7/2.0", "python": sys.version.split()[0]},
        "anonymous": anonymous,
        "keys": {"include_team_keys_true": with_teams, "include_team_keys_false": without_teams,
                 "team_only": team_only},
        "version": exposed_version(base, a.timeout, ctx),
        "summary": summary,
    }
    label = re.sub(r"[^a-z0-9_-]+", "", (a.origin or "local").lower()) or "local"
    output = a.output or "p7_%s_%s.json" % (datetime.now(UTC).strftime("%Y%m%d_%H%M%SZ"), label)
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, sort_keys=True)

    print("\nSummary:")
    for line in summary or ["Nothing to comment on."]:
        print("  · " + line)
    print("\nFile: %s" % os.path.abspath(output))
    print("It holds status codes, headers and content markers; no keys, tokens or bodies.")
    if all(r.get("status") is None for r in anonymous.values()):
        print("\nNo route answered: check the URL, network, proxy and certificate (--insecure only for diagnosis).",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
