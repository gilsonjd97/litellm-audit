"""Simulated LiteLLM proxy for the tests: a local HTTP server with configurable answers.

Besides the normal answers it reproduces the read failures the collector must tell apart
from an empty inventory: gateway login pages answering 200, pagination without
total_pages or ignored, 429 with Retry-After, versions that only list key hashes.
"""

import copy
import json
import ssl
import threading
import urllib.parse
from collections import namedtuple
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ADMIN_KEY = "sk-admin-test-0001"
TOKENS = ["sk-" + c * 61 for c in "ab"]

Raw = namedtuple("Raw", "status body content_type headers", defaults=(None,))
LOGIN_PAGE = Raw(200, "<!doctype html><html><head><title>Sign in</title></head><body>Login</body></html>", "text/html")
METRICS = Raw(200, "# HELP litellm_requests_total Requests\n# TYPE litellm_requests_total counter\n"
                   "litellm_requests_total 3\n", "text/plain")
SWAGGER = Raw(200, "<html><head><title>LiteLLM API - Swagger UI</title></head><body>swagger-ui</body></html>", "text/html")
UI_SHELL = Raw(200, "<!doctype html><html><head><title>LiteLLM Dashboard</title></head><body></body></html>", "text/html")

NORMAL = {
    "/health/readiness": {"status": "healthy", "db": "connected", "litellm_version": "1.80.0"},
    "/key/list": {"keys": [
        {"token": TOKENS[0], "key_alias": "app-web", "team_id": "t1", "user_id": "u2", "models": ["gpt-4o"],
         "expires": "2099-01-01T00:00:00Z", "max_budget": 10, "tpm_limit": 1000, "max_parallel_requests": 5,
         "created_at": "2026-09-01T00:00:00Z", "created_by": "u1"},
        {"token": TOKENS[1], "key_alias": None, "team_id": None, "user_id": "u1", "models": [],
         "expires": None, "created_at": "2025-01-01T00:00:00Z"},
    ], "total_pages": 1},
    "/user/list": {"users": [
        {"user_id": "u1", "user_email": "admin@example.com", "user_role": "proxy_admin", "teams": []},
        {"user_id": "u2", "user_email": "ana@example.com", "user_role": "internal_user", "teams": ["t1"]},
    ], "total_pages": 1},
    "/team/list": [{"team_id": "t1", "team_alias": "web-team", "models": ["gpt-4o"], "max_budget": 100,
                    "tpm_limit": 10000, "members_with_roles": [{"user_id": "u2", "role": "user"}]}],
    "/model/info": {"data": [
        {"model_name": "gpt-4o", "litellm_params": {"model": "openai/gpt-4o", "api_key": "sk-pro********",
                                                    "rpm": 100, "timeout": 60},
         "model_info": {"id": "m1", "mode": "chat", "max_input_tokens": 128000}},
        {"model_name": "exp-llama", "litellm_params": {"model": "hosted_vllm/llama",
                                                       "api_base": "http://user:secret@vllm:8000/v1?token=abc"},
         "model_info": {"id": "m2", "mode": "chat"}},
    ]},
    "/guardrails/list": {"guardrails": [{"guardrail_name": "pii", "litellm_params": {
        "guardrail": "presidio", "mode": "pre_call", "default_on": True}}]},
    "/get/config/callbacks": {"callbacks": [{"name": "langfuse"}], "alerts": [{"name": "slack"}]},
}
PUBLIC = {"/health/readiness"}


class Simulator:
    """with Simulator(...) as sim: ... sim.url ... sim.requests

    responses:     path -> JSON body or Raw, for authenticated requests (and PUBLIC paths).
    anonymous:     path -> JSON body or Raw, for requests without credentials.
    statuses:      path -> forced HTTP status for every request.
    listings:      path -> (field, items, with_total_pages): served page by page.
    ignore_pages:  listings always answer page 1.
    key_info:      token -> key object served by /key/info (for versions that only list hashes).
    throttle:      path -> number of 429 answers (with Retry-After: 0) before the real one.
    redirect_to:   base URL every request is redirected to.
    headers:       extra headers on every answer.
    tls:           (certificate file, key file): serve HTTPS on «localhost» instead of HTTP.
    """

    def __init__(self, responses=None, anonymous=None, statuses=None, listings=None, ignore_pages=False,
                 key_info=None, throttle=None, redirect_to=None, headers=None, tls=None):
        self.responses = copy.deepcopy(NORMAL if responses is None else responses)
        self.anonymous = anonymous or {}
        self.statuses = statuses or {}
        self.listings = listings or {}
        self.ignore_pages = ignore_pages
        self.key_info = key_info or {}
        self.throttle = dict(throttle or {})
        self.redirect_to = redirect_to
        self.headers = headers or {}
        self.requests = []
        self.calls = []  # (method, path, body bytes) of every request, whatever its method
        sim = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _record(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                sim.calls.append((self.command, urllib.parse.urlsplit(self.path).path, len(body)))

            def _refuse(self):
                self._record()
                self._send(Raw(405, {"error": "method not allowed"}, "application/json"))

            do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _refuse

            def do_GET(self):
                self._record()
                parts = urllib.parse.urlsplit(self.path)
                path, query = parts.path, dict(urllib.parse.parse_qsl(parts.query))
                auth = self.headers.get("Authorization")
                sim.requests.append((path, query, auth))
                if sim.redirect_to:
                    return self._send(Raw(302, "", "text/html"), {"Location": sim.redirect_to + self.path})
                if sim.throttle.get(path):
                    sim.throttle[path] -= 1
                    return self._send(Raw(429, {"error": "rate limited"}, "application/json"), {"Retry-After": "0"})
                if path in sim.statuses:
                    return self._send(Raw(sim.statuses[path], {"error": "forced"}, "application/json"))
                authorized = auth == "Bearer " + ADMIN_KEY
                if not authorized and path not in PUBLIC:
                    return self._send(sim.anonymous.get(path, Raw(401, {"error": "auth"}, "application/json")))
                if path in sim.listings:
                    return self._send(sim._page(path, query))
                if path == "/key/info":
                    return self._send(sim._key_info(query.get("key")))
                if path in sim.responses:
                    return self._send(sim.responses[path])
                return self._send(Raw(404, {"detail": "Not Found"}, "application/json"))

            def _send(self, answer, extra=None):
                if not isinstance(answer, Raw):
                    answer = Raw(200, answer, "application/json")
                body = answer.body if isinstance(answer.body, (str, bytes)) else json.dumps(answer.body)
                body = body.encode() if isinstance(body, str) else body
                self.send_response(answer.status)
                self.send_header("Content-Type", answer.content_type)
                self.send_header("Content-Length", str(len(body)))
                for k, v in dict(sim.headers, **(answer.headers or {}), **(extra or {})).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*tls)
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
            self.url = "https://localhost:%d" % self.port
        else:
            self.url = "http://127.0.0.1:%d" % self.port

    def _page(self, path, query):
        field, items, with_total = self.listings[path]
        size = int(query.get("size") or query.get("page_size") or 10)
        page = 1 if self.ignore_pages else int(query.get("page", 1))
        body = {field: items[(page - 1) * size: page * size]}
        if with_total:
            body["total_pages"] = max(1, -(-len(items) // size))
        return body

    def _key_info(self, token):
        if token not in self.key_info:
            return Raw(404, {"error": "not found"}, "application/json")
        return {"key": token, "info": {f: v for f, v in self.key_info[token].items() if f != "token"}}

    def count(self, path):
        return sum(1 for p, _, _ in self.requests if p == path)

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def keys(n):
    """n distinct, well-governed keys in the format of /key/list."""
    base = NORMAL["/key/list"]["keys"][0]
    return [dict(base, token="sk-%060d" % i, key_alias="key-%d" % i) for i in range(n)]
