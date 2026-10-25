"""One case per API control (healthy instance passes, one mutation fails it, no data never
passes or fails), plus the behaviors that earlier reviews found wrong."""

import copy
import unittest

from fixtures import (CATALOG, NOW, ago, ahead, config, empty_evidence, evaluate, evidence, key, model, probe,
                      result)
from litellm_audit import controls
from litellm_audit.controls import CONTROLS, Context


def check(cid, ev=None, cfg=None):
    ctx = Context(ev if ev is not None else evidence(), cfg or config(), CATALOG, NOW)
    return CONTROLS[cid](ctx)


def _more_admins(n):
    def mutate(ev, cfg):
        ev["users"] += [{"user_id": "u-x%d" % i, "user_email": "x%d@example.com" % i, "user_role": "proxy_admin",
                         "teams": [], "models": []} for i in range(n)]
    return mutate


def _no_viewers(ev, cfg):
    ev["users"] = [u for u in ev["users"] if u["user_role"] != "proxy_admin_viewer"]
    _more_admins(1)(ev, cfg)


def _expired_key(ev, cfg):
    ev["keys"].append(dict(key(ev, "app-chat-prod"), key_alias="old", expires=ago(5)))


def _anon(route, **kw):
    return lambda ev, cfg: ev["anonymous"].update({route: probe(**kw)})


# For every API control, the smallest change to the healthy instance that must make it fail.
BREAK = {
    "D1.01": lambda ev, cfg: ev["version"].update(value="1.82.7"),
    "D2.01": _anon("/key/list", status=200, content=True),
    "D2.02": _anon("/v1/models", status=200, content=True),
    "D2.03": lambda ev, cfg: ev.update(unknown_key=probe(200, True)),
    "D2.04": _anon("/docs", status=200, content=True),
    "D2.05": _anon("/metrics", status=200, content=True, litellm=True),
    "D2.06": lambda ev, cfg: ev["meta"].update(origin="external"),
    "D2.07": lambda ev, cfg: ev["tls"].update(valid=False, error="self-signed certificate"),
    "D3.01": lambda ev, cfg: key(ev, "app-chat-prod").update(expires=None),
    "D3.02": lambda ev, cfg: key(ev, "admin-ana").update(max_budget=None),
    "D3.03": lambda ev, cfg: key(ev, "admin-ana").update(tpm_limit=None),
    "D3.04": lambda ev, cfg: key(ev, "admin-ana").update(max_parallel_requests=None),
    "D3.05": lambda ev, cfg: key(ev, "admin-ana").update(models=[]),
    "D3.06": lambda ev, cfg: key(ev, "app-chat-prod").update(team_id=None),
    "D3.07": lambda ev, cfg: key(ev, "app-chat-prod").update(key_alias=None),
    "D3.08": lambda ev, cfg: key(ev, "app-chat-prod").update(last_active=ago(200)),
    "D3.09": lambda ev, cfg: key(ev, "app-chat-prod").update(created_at=ago(400), expires=None),
    "D3.10": _expired_key,
    "D3.11": lambda ev, cfg: key(ev, "admin-ana").update(expires=None),
    "D3.14": lambda ev, cfg: key(ev, "app-chat-prod").update(models=[]),
    "D4.01": _more_admins(4),
    "D4.02": _no_viewers,
    "D4.03": lambda ev, cfg: ev["users"][3].update(teams=[]),
    "D4.04": lambda ev, cfg: ev["teams"][0].update(max_budget=None),
    "D4.05": lambda ev, cfg: ev["teams"][0].update(tpm_limit=None),
    "D4.06": lambda ev, cfg: ev["teams"][0].update(models=[]),
    "D4.07": lambda ev, cfg: ev["teams"][0].update(members=[]),
    "D4.10": lambda ev, cfg: key(ev, "app-chat-prod").update(created_by="u-ana"),
    "D4.11": lambda ev, cfg: ev["teams"][0].update(team_alias="AI Lab"),
    "D5.01": lambda ev, cfg: model(ev, "gpt-4o").update(api_key_state="plaintext"),
    "D5.02": lambda ev, cfg: model(ev, "gpt-4o").update(api_base="http://api.openai.com/v1"),
    "D5.03": lambda ev, cfg: model(ev, "gpt-4o").update(rpm=None, tpm=None),
    "D5.05": lambda ev, cfg: cfg.update(approved_models=["gpt-4", "qwen3-*", "exp-llama4", "dolphin-uncensored",
                                                         "stt-whisper"]),
    "D5.08": lambda ev, cfg: model(ev, "stt-whisper").update(model_name="tts-whisper"),
    "D5.09": lambda ev, cfg: model(ev, "exp-llama4").update(model_name="llama4-exp"),
    "D5.10": lambda ev, cfg: key(ev, "admin-ana").update(models=[]),
    "D5.11": lambda ev, cfg: key(ev, "restricted-ana").update(expires=None),
    "D5.12": lambda ev, cfg: (model(ev, "gpt-4o").update(max_input_tokens=1000000), key(ev, "admin-ana").update(models=[])),
    "D5.13": lambda ev, cfg: model(ev, "qwen3-32b").update(input_cost_per_token=None, output_cost_per_token=0),
    "D5.14": lambda ev, cfg: model(ev, "gpt-4o").update(timeout=None),
    "D6.01": lambda ev, cfg: ev.update(guardrails=[g for g in ev["guardrails"] if "pii" not in g["name"]]),
    "D6.02": lambda ev, cfg: ev.update(guardrails=[g for g in ev["guardrails"] if "injection" not in g["name"]]),
    "D6.03": lambda ev, cfg: [g.update(default_on=False) for g in ev["guardrails"]],
    "D7.01": lambda ev, cfg: ev["callbacks"].update(callbacks=[]),
    "D7.02": lambda ev, cfg: ev["callbacks"].update(alerts=0),
    "D9.06": lambda ev, cfg: ev["readiness"].update(db="disconnected"),
}


class EveryControl(unittest.TestCase):
    def test_every_control_has_a_failing_case(self):
        self.assertEqual(set(CONTROLS), set(BREAK))

    def test_healthy_instance_passes(self):
        for cid in sorted(CONTROLS):
            with self.subTest(control=cid):
                r = check(cid)
                self.assertEqual(r["state"], "pass", r.get("detail"))

    def test_mutation_fails(self):
        for cid, mutate in sorted(BREAK.items()):
            with self.subTest(control=cid):
                ev, cfg = evidence(), config()
                mutate(ev, cfg)
                r = check(cid, ev, cfg)
                self.assertEqual(r["state"], "fail", r.get("detail"))

    def test_without_data_never_passes_or_fails(self):
        for cid in sorted(CONTROLS):
            with self.subTest(control=cid):
                r = check(cid, empty_evidence())
                self.assertIn(r["state"], ("not_verified", "not_applicable"), r.get("detail"))

    def test_empty_lists_read_from_the_api_are_not_a_pass(self):
        ev = evidence()
        ev.update(keys=[], users=[], models=[])
        for cid in ("D3.10", "D4.01", "D5.01", "D5.02"):
            with self.subTest(control=cid):
                self.assertEqual(check(cid, ev)["state"], "not_verified")


class Caveats(unittest.TestCase):
    def test_limits_that_no_deployment_reports_say_so(self):
        ev = evidence()
        for m in ev["models"]:
            m.update(rpm=None, tpm=None, timeout=None)
        for cid, field in (("D5.03", "rpm or tpm"), ("D5.14", "timeout")):
            r = check(cid, ev)
            self.assertEqual(r["state"], "fail")
            self.assertIn("None of the deployments reports %s" % field, r["detail"])

    def test_no_caveat_when_some_deployments_report_them(self):
        ev = evidence()
        model(ev, "gpt-4o").update(rpm=None, tpm=None)
        self.assertNotIn("None of the deployments", check("D5.03", ev)["detail"])

    def test_api_that_hides_backend_keys_is_explained(self):
        ev = evidence()
        for m in ev["models"]:
            m["api_key_state"] = "absent"
        r = check("D5.01", ev)
        self.assertEqual(r["state"], "pass")
        self.assertIn("returns no api_key", r["detail"])


class Exposure(unittest.TestCase):
    """Only a rejection proves a route is closed; a 200 must carry the route's own content."""

    def test_management_route_codes(self):
        for status, content, expected in ((401, False, "pass"), (404, False, "pass"), (200, True, "fail"),
                                          (200, False, "not_verified"), (500, False, "not_verified"),
                                          (302, False, "not_verified"), (429, False, "not_verified"),
                                          (None, False, "not_verified")):
            with self.subTest(status=status, content=content):
                ev = evidence()
                ev["anonymous"]["/user/list"] = probe(status, content)
                self.assertEqual(check("D2.01", ev)["state"], expected)

    def test_gateway_login_page_is_named_in_the_detail(self):
        ev = evidence()
        ev["anonymous"]["/key/list"] = probe(200, False)
        self.assertIn("gateway login page", check("D2.01", ev)["detail"])

    def test_unknown_key_only_passes_on_400_401_403(self):
        for status, content, expected in ((401, False, "pass"), (403, False, "pass"), (200, True, "fail"),
                                          (200, False, "not_verified"), (500, False, "not_verified"),
                                          (302, False, "not_verified"), (429, False, "not_verified")):
            with self.subTest(status=status):
                ev = evidence()
                ev["unknown_key"] = probe(status, content)
                self.assertEqual(check("D2.03", ev)["state"], expected)

    def test_docs_with_errors_are_not_closed(self):
        ev = evidence()
        ev["anonymous"].update({"/docs": probe(None), "/openapi.json": probe(503)})
        self.assertEqual(check("D2.04", ev)["state"], "not_verified")

    def test_metrics_from_another_service_still_fail(self):
        ev = evidence()
        ev["anonymous"]["/metrics"] = probe(200, True, litellm=False)
        r = check("D2.05", ev)
        self.assertEqual(r["state"], "fail")
        self.assertIn("another service", r["detail"])

    def test_metrics_page_that_is_not_prometheus_is_inconclusive(self):
        ev = evidence()
        ev["anonymous"]["/metrics"] = probe(200, False)
        self.assertEqual(check("D2.05", ev)["state"], "not_verified")


class AdminUI(unittest.TestCase):
    def test_result_depends_on_origin(self):
        self.assertEqual(check("D2.06", evidence("internal"))["state"], "pass")
        r = check("D2.06", evidence("external"))
        self.assertEqual((r["state"], r["title"]), ("fail", "Admin UI reachable from the Internet"))
        r = check("D2.06", evidence(None))
        self.assertEqual(r["state"], "not_verified")
        self.assertIn("--origin", r["detail"])

    def test_open_api_is_counted_in_d201_not_twice(self):
        ev = evidence()
        ev["anonymous"]["/key/list"] = probe(200, True)
        r = check("D2.06", ev)
        self.assertEqual(r["state"], "pass")
        self.assertIn("D2.01", r["detail"])

    def test_closed_ui_passes_and_redirect_counts_as_published(self):
        for status in (401, 404):
            ev = evidence("external")
            ev["ui"]["status"] = status
            self.assertEqual(check("D2.06", ev)["state"], "pass", status)
        ev = evidence("external")
        ev["ui"].update(status=302, location="/ui/login/")
        self.assertEqual(check("D2.06", ev)["state"], "fail")

    def test_ui_without_answer_is_inconclusive(self):
        ev = evidence()
        ev["ui"]["status"] = None
        self.assertEqual(check("D2.06", ev)["state"], "not_verified")

    def test_size_in_bytes_not_zero_kb(self):
        ev = evidence()
        ev["ui"]["bytes"] = 203
        self.assertIn("203 bytes", check("D2.06", ev)["detail"])


class TLS(unittest.TestCase):
    def test_http_downgrade_fails_even_with_insecure_or_proxy(self):
        for tls in ({"scheme": "https", "skipped": "run with --insecure"},
                    {"scheme": "https", "via_proxy": "http://egress:3128"},
                    evidence()["tls"]):
            with self.subTest(tls=tls):
                ev = evidence()
                ev["tls"] = tls
                ev["ui"]["http_downgrade"] = "http://litellm.example.com/ui/login/"
                r = check("D2.07", ev)
                self.assertEqual(r["state"], "fail")
                self.assertIn("X-Forwarded-Proto", r["detail"])

    def test_insecure_without_downgrade_leaves_the_certificate_unchecked(self):
        ev = evidence()
        ev["tls"] = {"scheme": "https", "skipped": "run with --insecure"}
        self.assertEqual(check("D2.07", ev)["state"], "not_verified")

    def test_plain_http(self):
        ev = evidence()
        ev["tls"] = {"scheme": "http", "host": "litellm.example.com"}
        self.assertEqual(check("D2.07", ev)["state"], "fail")
        ev["tls"] = {"scheme": "http", "host": "litellm.svc"}
        self.assertEqual(check("D2.07", ev)["state"], "not_verified")

    def test_certificate_expiring_soon_is_medium(self):
        ev = evidence()
        ev["tls"]["days_to_expiry"] = 5
        r = check("D2.07", ev)
        self.assertEqual((r["state"], r["severity"]), ("fail", "medium"))


class Keys(unittest.TestCase):
    def test_unknown_spend_is_not_an_unused_key(self):
        ev = evidence()
        for k in ev["keys"]:
            k.update(last_active=None, created_at=ago(200), spend=None)
        self.assertEqual(check("D3.08", ev)["state"], "not_verified")
        key(ev, "app-chat-prod")["spend"] = 0
        self.assertEqual(check("D3.08", ev)["state"], "fail")

    def test_zero_budget_is_a_budget(self):
        ev = evidence()
        key(ev, "admin-ana")["max_budget"] = 0
        self.assertEqual(check("D3.02", ev)["state"], "pass")

    def test_admin_key_limit_is_configurable(self):
        ev = evidence()
        ev["keys"] += [dict(key(ev, "admin-ana"), key_alias="admin-%d" % i) for i in range(2)]
        self.assertEqual(check("D3.11", ev)["state"], "fail")
        self.assertEqual(check("D3.11", ev, config(max_keys_per_admin=3))["state"], "pass")

    def test_no_admin_users_is_not_verified(self):
        ev = evidence()
        ev["users"] = [u for u in ev["users"] if u["user_role"] != "proxy_admin"]
        self.assertEqual(check("D4.01", ev)["state"], "not_verified")

    def test_user_models_limit_personal_keys(self):
        ev = evidence()
        ev["keys"] = [{"hash": "b", "models": [], "user_id": "u1"}]
        ev["users"] = [{"user_id": "u1", "models": ["gpt-small"]}]
        ev["models"] = [{"model_name": "exp-uncensored", "underlying": "ollama/x"},
                        {"model_name": "gpt-small", "underlying": "openai/gpt-4o-mini"}]
        ctx = Context(ev, config(), CATALOG, NOW)
        self.assertIsNone(ctx.reach(ctx.keys[0], "exp-uncensored"))
        self.assertEqual(ctx.reach(ctx.keys[0], "gpt-small"), "explicit")
        self.assertFalse(ctx.full_access(ctx.keys[0]))
        ctx = Context(ev, config(user_models_limit_keys=False), CATALOG, NOW)
        self.assertEqual(ctx.reach(ctx.keys[0], "exp-uncensored"), "wildcard")

    def test_unguarded_key_expiring_too_late(self):
        ev = evidence()
        key(ev, "restricted-ana")["expires"] = ahead(90)
        self.assertEqual(check("D5.11", ev)["state"], "fail")


class Models(unittest.TestCase):
    def test_inventory_does_not_match_substrings(self):
        self.assertIsNone(controls.matches({"model_name": "gpt-4o", "underlying": "openai/gpt-4o"}, ["gpt-4"]))
        self.assertEqual(controls.matches({"model_name": "gpt-4o", "underlying": "openai/gpt-4o"}, ["openai/gpt-4*"]),
                         "openai/gpt-4*")
        self.assertEqual(controls.matches({"model_name": "Qwen3-32B"}, ["qwen3-*"]), "qwen3-*")

    def test_unguarded_flag_accepts_the_legacy_field_name(self):
        m = controls.classify({"model_name": "x", "model_info_flags": {"sin_guardrails": True}}, config())
        self.assertTrue(m["unguarded"])

    def test_internal_host_settings(self):
        self.assertTrue(controls.internal_host("vllm"))
        self.assertFalse(controls.internal_host("vllm", {"bare_hostnames_are_internal": False}))
        self.assertTrue(controls.internal_host("gpu01.corp.example", {"internal_domains": ["corp.example"]}))
        self.assertTrue(controls.internal_host("10.1.2.3"))
        self.assertFalse(controls.internal_host("api.openai.com"))

    def test_teams_with_access(self):
        ctx = Context(evidence(), config(), CATALOG, NOW)
        self.assertEqual([t["team_id"] for t in ctx.teams_with_access("exp-llama4")], ["t-lab"])
        self.assertEqual(ctx.teams_with_access("dolphin-uncensored"), [])


class Versions(unittest.TestCase):
    def test_exact_and_range_advisories(self):
        advisories = [{"version": "1.82.7"}, {"from": "1.90.0", "to": "1.90.4"}]
        self.assertTrue(controls.affected_by("1.82.7", advisories))
        self.assertTrue(controls.affected_by("1.82.7.post1", advisories))
        self.assertTrue(controls.affected_by("1.90.2", advisories))
        self.assertFalse(controls.affected_by("1.90.5", advisories))
        self.assertFalse(controls.affected_by("1.82.70", advisories))

    def test_extra_advisories_from_the_configuration(self):
        cfg = config(extra_compromised_versions=[{"version": "1.80.0", "reason": "internal advisory"}])
        self.assertEqual(check("D1.01", evidence(), cfg)["state"], "fail")

    def test_unreadable_version_is_not_verified(self):
        ev = evidence()
        ev["version"] = {"value": None}
        ev["readiness"].pop("litellm_version")
        self.assertEqual(check("D1.01", ev)["state"], "not_verified")


class Robustness(unittest.TestCase):
    def test_dates_never_raise(self):
        self.assertEqual(controls.parse_date(1767225600000).year, 2026)
        self.assertEqual(controls.parse_date(1767225600).year, 2026)
        self.assertIsNone(controls.parse_date(10 ** 30))
        self.assertIsNone(controls.parse_date("not a date"))
        ev = evidence()
        key(ev, "app-chat-prod")["expires"] = 1767225600000
        Context(ev, config(), CATALOG, NOW)

    def test_context_does_not_modify_the_evidence(self):
        ev = evidence()
        before = copy.deepcopy(ev)
        evaluate(ev)
        self.assertEqual(ev, before)

    def test_a_broken_control_does_not_stop_the_audit(self):
        ev = evidence()
        ev["teams"] = [{"team_id": "t", "team_alias": None, "members": None, "models": 5}]
        results, _ = evaluate(ev)
        self.assertTrue(all(r["state"] for r in results))
        self.assertIn("Evaluation error", result(results, "D4.06")["detail"])


if __name__ == "__main__":
    unittest.main()
