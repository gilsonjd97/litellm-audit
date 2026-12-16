"""Catalog and configuration validation, scoring, caps, exceptions and comparison."""

import copy
import datetime as dt
import unittest

from fixtures import CATALOG, NOW, config, empty_evidence, evaluate, evidence, probe, result
from litellm_audit import engine


def catalog():
    return copy.deepcopy(CATALOG)


def control(cat, cid):
    return next(c for c in cat["controls"] if c["id"] == cid)


class CatalogValidation(unittest.TestCase):
    def assertInvalid(self, cat, text):
        with self.assertRaises(engine.InvalidInput) as cm:
            engine.validate_catalog(cat)
        self.assertIn(text, str(cm.exception))

    def test_shipped_catalog_is_valid(self):
        self.assertEqual(engine.validate_catalog(catalog()), [])

    def test_context_severity_needs_both_keys(self):
        cat = catalog()
        control(cat, "D3.02")["severity"] = {"local": "low"}
        self.assertInvalid(cat, "D3.02")

    def test_unknown_severity(self):
        cat = catalog()
        control(cat, "D3.07")["severity"] = "severe"
        self.assertInvalid(cat, "D3.07")

    def test_renumbered_api_control(self):
        cat = catalog()
        control(cat, "D1.01")["id"] = "D1.99"
        self.assertInvalid(cat, "D1.99")

    def test_unknown_source_and_domain(self):
        cat = catalog()
        control(cat, "D9.06").update(source="intuition", domain="D99")
        self.assertInvalid(cat, "intuition")
        self.assertInvalid(cat, "D99")

    def test_incomplete_scoring(self):
        cat = catalog()
        del cat["scoring"]["points"]["medium"]
        self.assertInvalid(cat, "scoring.points")
        cat = catalog()
        cat["scoring"]["min_coverage_for_grade"] = 150
        self.assertInvalid(cat, "min_coverage_for_grade")

    def test_duplicate_control(self):
        cat = catalog()
        cat["controls"].append(copy.deepcopy(control(cat, "D3.07")))
        self.assertInvalid(cat, "duplicate")

    def test_bad_compromised_version(self):
        cat = catalog()
        cat["compromised_versions"]["advisories"].append({"version": "latest", "reason": "x", "source": "https://x"})
        self.assertInvalid(cat, "latest")

    def test_every_advisory_needs_a_reason_and_an_https_source(self):
        for advisory, problem in (({"version": "1.2.3", "reason": "x"}, "source"),
                                  ({"version": "1.2.3", "reason": "x", "source": None}, "source"),
                                  ({"version": "1.2.3", "reason": "x", "source": "http://example.com/a"}, "source"),
                                  ({"version": "1.2.3", "source": "https://example.com/a"}, "reason")):
            cat = catalog()
            cat["compromised_versions"]["advisories"].append(advisory)
            self.assertInvalid(cat, problem)
        with self.assertRaises(engine.InvalidInput):
            engine.validate_config(config(extra_compromised_versions=[{"version": "1.2.3", "reason": "x"}]))

    def test_the_list_needs_its_review_date(self):
        cat = catalog()
        cat["compromised_versions"]["updated"] = None
        self.assertInvalid(cat, "updated")

    def test_shipped_advisories_are_all_sourced(self):
        for a in CATALOG["compromised_versions"]["advisories"]:
            self.assertTrue(a["source"].startswith("https://"), a)

    def test_stale_list_notice(self):
        cat = catalog()
        cat["compromised_versions"]["updated"] = "2026-01-01"
        notices = engine.config_notices(cat, config(), dt.date(2026, 10, 26))
        self.assertTrue(any("last reviewed on 2026-01-01" in n for n in notices), notices)
        fresh = engine.config_notices(CATALOG, config(), dt.date.fromisoformat(CATALOG["compromised_versions"]["updated"]))
        self.assertFalse(any("last reviewed" in n for n in fresh))

    def test_check_missing_from_catalog_is_a_warning(self):
        cat = catalog()
        cat["controls"] = [c for c in cat["controls"] if c["id"] != "D9.06"]
        self.assertTrue(any("D9.06" in w for w in engine.validate_catalog(cat)))

    def test_malformed_top_level_types_raise_invalid_input(self):
        cat = catalog()
        cat.update(scoring=[], domains="bad", controls="bad")
        with self.assertRaises(engine.InvalidInput):
            engine.validate_catalog(cat)


class ConfigValidation(unittest.TestCase):
    def test_shipped_config_is_valid(self):
        engine.validate_config(config())

    def test_problems_are_listed_together(self):
        with self.assertRaises(engine.InvalidInput) as cm:
            engine.validate_config({"edition": "premium", "team_name_pattern": "(", "unused_days": "90",
                                    "origin": "home", "approved_models": "gpt-4o", "user_models_limit_keys": "yes"})
        self.assertEqual(len(cm.exception.problems), 6)

    def test_log_callbacks_must_be_a_list_of_names(self):
        with self.assertRaises(engine.InvalidInput):
            engine.validate_config(config(log_callbacks="my_logger.proxy_handler_instance"))

    def test_non_string_team_name_pattern_raises_invalid_input(self):
        with self.assertRaises(engine.InvalidInput):
            engine.validate_config(config(team_name_pattern=123))

    def test_unknown_config_key_produces_notice(self):
        notices = engine.config_notices(CATALOG, config(log_callback=["loki"]), dt.date.fromisoformat(
            CATALOG["compromised_versions"]["updated"]))
        self.assertTrue(any("log_callback" in n for n in notices), notices)


class Scoring(unittest.TestCase):
    def test_healthy_instance(self):
        _, sc = evaluate()
        self.assertEqual((sc["score"], sc["grade"], sc["cap"]), (100, "A", None))

    def test_no_grade_without_data(self):
        _, sc = evaluate(empty_evidence())
        self.assertEqual((sc["score"], sc["verified"], sc["states"]["pass"]), (None, 0, 0))
        self.assertEqual(sc["cap"]["kind"], "no_grade")

    def test_low_coverage_caps_at_c(self):
        ev = evidence()
        for block in ("keys", "users", "teams"):
            ev[block] = None
        _, sc = evaluate(ev)
        self.assertLess(sc["coverage"], CATALOG["scoring"]["min_coverage_above_c"])
        self.assertEqual(sc["cap"]["kind"], "coverage")
        self.assertLessEqual(sc["score"], CATALOG["scoring"]["max_score_low_coverage"])

    def test_global_cap_comes_from_the_catalog(self):
        ev = evidence()
        ev["version"]["value"] = "1.82.7"
        _, sc = evaluate(ev)
        self.assertEqual((sc["score"], sc["cap"]["controls"]), (19, ["D1.01"]))
        cat = catalog()
        control(cat, "D1.01").pop("global_cap")
        control(cat, "D9.06")["global_cap"] = 10
        ev = evidence()
        ev["readiness"]["db"] = "disconnected"
        _, sc = evaluate(ev, catalog=cat)
        self.assertEqual((sc["score"], sc["cap"]["controls"]), (10, ["D9.06"]))

    def test_critical_failure_caps_at_49(self):
        ev = evidence()
        ev["anonymous"]["/key/list"] = probe(200, True)
        _, sc = evaluate(ev)
        self.assertEqual((sc["score"], sc["cap"]["kind"]), (49, "critical"))

    def test_cap_is_not_reported_when_mean_is_already_lower(self):
        cat = catalog()
        cat["scoring"]["max_score_with_critical"] = 99
        ev = evidence()
        ev["anonymous"]["/key/list"] = probe(200, True)
        _, sc = evaluate(ev, catalog=cat)
        self.assertLess(sc["score"], 99)
        self.assertIsNone(sc["cap"])

    def test_points_come_from_the_catalog(self):
        ev = evidence()
        ev["readiness"]["db"] = "disconnected"
        _, sc = evaluate(ev)
        self.assertEqual(sc["domains"]["D9"]["score"], 80)
        cat = catalog()
        cat["scoring"]["points"]["high"] = 50
        _, sc = evaluate(ev, catalog=cat)
        self.assertEqual(sc["domains"]["D9"]["score"], 50)

    def test_ratio_raises_the_severity(self):
        ev = evidence()
        for k in ev["keys"]:
            k["expires"] = None
        results, _ = evaluate(ev)
        self.assertEqual(result(results, "D3.01")["severity"], "high")

    def test_invalid_severity_falls_back_to_medium(self):
        cat = catalog()
        control(cat, "D7.01")["severity"] = None
        ev = evidence()
        ev["callbacks"]["callbacks"] = []
        results, _ = evaluate(ev, catalog=cat)
        self.assertEqual(result(results, "D7.01")["severity"], "medium")


class Coverage(unittest.TestCase):
    def test_questionnaire_does_not_make_the_score_provisional(self):
        _, sc = evaluate()
        self.assertFalse(sc["provisional"])
        self.assertEqual(sc["unverified_domains"], [])
        self.assertIn("Process and organization", sc["questionnaire_domains"])

    def test_collection_failure_makes_it_provisional(self):
        ev = evidence()
        ev.update(guardrails=None, callbacks=None)
        _, sc = evaluate(ev)
        self.assertTrue(sc["provisional"])
        self.assertEqual(sc["unverified_domains"], ["Content protection", "Observability and response"])

    def test_domain_with_little_evidence_is_provisional(self):
        ev = evidence()
        ev["anonymous"] = {r: probe(None) for r in ev["anonymous"]}
        ev["unknown_key"] = probe(None)
        _, sc = evaluate(ev)
        self.assertLess(sc["domains"]["D2"]["coverage"], 50)
        self.assertTrue(sc["domains"]["D2"]["provisional"])

    def test_not_covered_is_outside_the_denominator_and_explained(self):
        results, sc = evaluate()
        applicable = sum(1 for r in results if r["state"] not in engine.EXCLUDED)
        self.assertEqual(sc["applicable"], applicable)
        self.assertEqual(sc["states"]["not_covered"], sum(sc["not_covered"].values()))
        reasons = {r["not_covered_reason"] for r in results if r["state"] == "not_covered"}
        self.assertEqual(reasons, {"questionnaire", "phase_2", "source_not_queried"})
        self.assertFalse(any("not_covered_reason" in r for r in results if r["state"] != "not_covered"))

    def test_enterprise_controls(self):
        results, _ = evaluate()
        self.assertEqual(result(results, "D6.05")["state"], "not_applicable")
        results, _ = evaluate(cfg=config(edition="enterprise"))
        self.assertEqual(result(results, "D6.05")["not_covered_reason"], "phase_3")


class Exceptions(unittest.TestCase):
    def setUp(self):
        self.ev = evidence()
        self.ev["readiness"]["db"] = "disconnected"

    def with_exception(self, exc):
        return config(exceptions={"D9.06": exc})

    def test_active_exception_is_accepted(self):
        results, sc = evaluate(self.ev, self.with_exception(
            {"reason": "migration", "owner": "ana", "granted": "2026-10-01", "expires": "2026-12-31"}))
        r = result(results, "D9.06")
        self.assertEqual(r["state"], "accepted")
        self.assertIn("ana", r["detail"])
        self.assertEqual(sc["score"], 100)

    def test_expired_exception_counts_again(self):
        results, _ = evaluate(self.ev, self.with_exception({"reason": "migration", "owner": "ana", "expires": "2026-10-01"}))
        self.assertEqual(result(results, "D9.06")["state"], "fail")
        self.assertIn("expired", result(results, "D9.06")["detail"])

    def test_free_text_exception_is_not_applied(self):
        results, _ = evaluate(self.ev, self.with_exception("we know"))
        self.assertEqual(result(results, "D9.06")["state"], "fail")

    def test_notices(self):
        cfg = config(exceptions={"D9.06": "we know", "D0.00": {"reason": "x", "owner": "y", "expires": "2030-01-01"},
                                 "D3.07": {"reason": "x", "owner": "y", "expires": "2026-11-01"},
                                 "_example": {"reason": "ignored"}})
        notices = " | ".join(engine.config_notices(CATALOG, cfg, NOW.date()))
        self.assertIn("D9.06 is not applied", notices)
        self.assertIn("D0.00 does not match", notices)
        self.assertIn("D3.07 expires on 2026-11-01", notices)
        self.assertNotIn("_example", notices)

    def test_dates(self):
        self.assertEqual(engine._iso_date("2026-12-31"), dt.date(2026, 12, 31))
        self.assertIsNone(engine._iso_date("31/12/2026"))


class Comparison(unittest.TestCase):
    def previous(self, states, **kw):
        prev = {"date": "2026-09-01", "url": "https://litellm.example.com", "origin": "internal",
                "score": {"score": 70, "coverage": 50},
                "controls": [{"id": cid, "state": st} for cid, st in states.items()]}
        prev.update(kw)
        return prev

    def test_groups(self):
        def r(cid, st):
            return {"id": cid, "state": st, "title": cid}
        now = [r("A", "fail"), r("B", "fail"), r("C", "pass"), r("D", "accepted"), r("E", "not_verified"),
               r("F", "not_covered")]
        c = engine.compare(CATALOG, now, self.previous({"A": "pass", "B": "not_verified", "C": "fail", "D": "fail",
                                                        "E": "fail", "F": "not_verified"}), {"origin": "internal"})
        groups = {g: [x[0]["id"] for x in c[g]] for g in engine.COMPARISON_GROUPS}
        self.assertEqual(groups, {"new_failures": ["A"], "first_verified": ["B"], "fixed": ["C"], "accepted": ["D"],
                                  "no_longer_verified": ["E"], "other": ["F"]})

    def test_change_of_origin_is_not_a_fix(self):
        now = [{"id": "D2.06", "state": "pass", "title": "x"}]
        c = engine.compare(CATALOG, now, self.previous({"D2.06": "fail"}, origin="external"), {"origin": "internal"})
        self.assertEqual(c["fixed"], [])
        self.assertEqual([x[0]["id"] for x in c["other"]], ["D2.06"])
        self.assertTrue(any("vantage point" in n for n in c["notices"]))
        c = engine.compare(CATALOG, now, self.previous({"D2.06": "fail"}), {"origin": "internal"})
        self.assertEqual(len(c["fixed"]), 1)
        self.assertFalse(any("vantage point" in n for n in c["notices"]))

    def test_notices_for_different_runs(self):
        run_before = {"catalog": {"version": "1.0", "sha256": "a"}, "config": {"sha256": "c"}, "flags": {"insecure": False}}
        run_now = {"catalog": {"version": "2.0", "sha256": "b"}, "config": {"sha256": "c"}, "flags": {"insecure": True}}
        c = engine.compare(CATALOG, [], self.previous({}, run=run_before, url="https://other.example.com"),
                           {"url": "https://litellm.example.com", "origin": "internal", "run": run_now})
        notices = " | ".join(c["notices"])
        self.assertIn("another instance", notices)
        self.assertIn("catalog changed (version 1.0 → 2.0)", notices)
        self.assertIn("insecure: False → True", notices)
        self.assertNotIn("configuration changed", notices)

    def test_controls_without_state_are_left_out(self):
        now = [{"id": "D3.01", "state": "pass", "title": "x"}]
        c = engine.compare(CATALOG, now, {"controls": [{"id": "D3.01"}]}, {})
        self.assertEqual(c["fixed"], [])
        self.assertTrue(any("no state" in n for n in c["notices"]))


if __name__ == "__main__":
    unittest.main()
