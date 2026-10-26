"""Sanitized evidence of a well-governed instance, in the format the collector produces."""

import copy
import datetime as dt
import os

from litellm_audit import SCHEMA, engine
from litellm_audit.collector import ANONYMOUS_ROUTES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "litellm_audit")
CATALOG = engine.load(os.path.join(PACKAGE, "catalog.json"))
CONFIG = engine.load(os.path.join(PACKAGE, "config.json"))
NOW = dt.datetime(2026, 10, 22, 12, 0, tzinfo=dt.UTC)


def ago(days):
    return (NOW - dt.timedelta(days=days)).isoformat()


def ahead(days):
    return (NOW + dt.timedelta(days=days)).isoformat()


def probe(status=401, content=False, litellm=False, location=None):
    return {"status": status, "content": content, "location": location, "litellm": litellm}


def _key(alias, **kw):
    k = {"hash": "h-" + alias, "key_alias": alias, "key_name": None, "expires": ahead(60), "max_budget": 50,
         "budget_duration": "30d", "spend": 3.2, "rpm_limit": 60, "tpm_limit": 10000, "max_parallel_requests": 5,
         "models": [], "team_id": None, "user_id": None, "created_at": ago(30), "created_by": "u-admin1",
         "last_active": ago(1), "blocked": False, "allowed_routes": []}
    k.update(kw)
    return k


def _model(name, underlying, api_base, **kw):
    m = {"model_name": name, "underlying": underlying, "api_base": api_base, "api_base_sanitized": False,
         "api_key_state": "reference", "rpm": 100, "tpm": 100000, "timeout": 120, "mode": "chat",
         "max_input_tokens": 32000, "input_cost_per_token": 1e-7, "output_cost_per_token": 2e-7,
         "access_groups": [], "id": name, "model_info_flags": {}}
    m.update(kw)
    return m


def evidence(origin="internal"):
    return {
        "meta": {"url": "https://litellm.example.com", "date": NOW.isoformat(), "tool": "test", "schema": SCHEMA,
                 "origin": origin},
        "errors": {}, "notices": {},
        "readiness": {"status": "connected", "db": "connected", "litellm_version": "1.80.0"},
        "version": {"value": "1.80.0", "source": "/health/readiness"},
        "anonymous": {route: probe() for route in ANONYMOUS_ROUTES},
        "unknown_key": probe(),
        "ui": {"status": 200, "location": None, "bytes": 21407, "title": "LiteLLM Dashboard", "login_status": 200,
               "login_location": None, "login_title": "LiteLLM Dashboard", "slash_status": 200,
               "slash_location": None, "http_downgrade": None, "http_downgrade_trailing": False, "plain": None,
               "login_plain_refs": [], "hsts": None},
        "tls": {"scheme": "https", "host": "litellm.example.com", "valid": True, "days_to_expiry": 80,
                "tls_version": "TLSv1.3"},
        "keys": [
            _key("app-chat-prod", team_id="t-lab", models=["gpt-4o", "qwen3-32b"]),
            _key("admin-ana", user_id="u-admin1", models=["gpt-4o"], expires=ahead(20)),
            _key("lab-exp", team_id="t-lab", models=["exp-llama4", "stt-whisper"]),
            _key("restricted-ana", user_id="u-ana", models=["dolphin-uncensored"], expires=ahead(10)),
        ],
        "users": [
            {"user_id": "u-admin1", "user_email": "admin1@example.com", "user_role": "proxy_admin", "teams": [], "models": []},
            {"user_id": "u-admin2", "user_email": "admin2@example.com", "user_role": "proxy_admin", "teams": [], "models": []},
            {"user_id": "u-viewer", "user_email": "viewer@example.com", "user_role": "proxy_admin_viewer",
             "teams": ["t-lab"], "models": []},
            {"user_id": "u-ana", "user_email": "ana@example.com", "user_role": "internal_user", "teams": ["t-lab"],
             "models": []},
        ],
        "teams": [{"team_id": "t-lab", "team_alias": "ai-lab", "models": ["gpt-4o", "qwen3-32b", "exp-llama4", "stt-whisper"],
                   "max_budget": 500, "tpm_limit": 50000, "rpm_limit": 600, "max_parallel_requests": 20,
                   "members": ["u-ana", "u-viewer"], "blocked": False}],
        "models": [
            _model("gpt-4o", "openai/gpt-4o", "https://api.openai.com/v1", max_input_tokens=128000,
                   input_cost_per_token=2.5e-6, output_cost_per_token=1e-5),
            _model("qwen3-32b", "hosted_vllm/Qwen/Qwen3-32B", "http://vllm:8000/v1"),
            _model("exp-llama4", "hosted_vllm/meta/llama4", "http://vllm-exp.svc:8000/v1",
                   model_info_flags={"experimental": True}),
            _model("dolphin-uncensored", "hosted_vllm/dolphin", "http://10.0.0.5:8000/v1"),
            _model("stt-whisper", "hosted_vllm/whisper-large-v3", "http://whisper.svc:8000/v1", mode="audio_transcription"),
        ],
        "guardrails": [{"name": "presidio-pii", "type": "presidio", "mode": "pre_call", "default_on": True},
                       {"name": "prompt-injection", "type": "custom", "mode": "pre_call", "default_on": True}],
        "callbacks": {"callbacks": ["langfuse"], "alerts": 1},
    }


def config(**kw):
    cfg = copy.deepcopy(CONFIG)
    cfg["approved_models"] = ["gpt-4o", "qwen3-*", "exp-llama4", "dolphin-uncensored", "stt-whisper"]
    cfg.update(kw)
    return cfg


def empty_evidence():
    """What is left when no read could be confirmed."""
    blocks = ("readiness", "keys", "users", "teams", "models", "guardrails", "callbacks", "version")
    ev = {"meta": {"url": "https://litellm.example.com", "date": NOW.isoformat(), "origin": "internal"},
          "errors": {b: "simulated" for b in blocks}, "notices": {},
          "anonymous": None, "unknown_key": None, "ui": None, "tls": None, "version": {"value": None}}
    for b in blocks[:-1]:
        ev[b] = None
    return ev


def evaluate(ev=None, cfg=None, catalog=None):
    catalog = catalog or CATALOG
    results, ctx = engine.evaluate(catalog, ev if ev is not None else evidence(), cfg or config(), now=NOW)
    return results, engine.score(catalog, results)


def result(results, cid):
    return next(r for r in results if r["id"] == cid)


def key(ev, alias):
    return next(k for k in ev["keys"] if k["key_alias"] == alias)


def model(ev, name):
    return next(m for m in ev["models"] if m["model_name"] == name)
