"""Rule engine: validates the catalog, evaluates the evidence, and computes score and coverage."""

import datetime as dt
import hashlib
import json
import re
from collections import Counter

from .controls import CONTROLS, Context, list_age_days, not_verified, version_key
from .text import plural

STATES = ["fail", "pass", "accepted", "not_verified", "not_covered", "not_applicable", "out_of_scope"]
STATE_LABELS = {"fail": "Fail", "pass": "Pass", "accepted": "Accepted risk", "not_verified": "Not verified",
                "not_covered": "Not covered by this version", "not_applicable": "Not applicable",
                "out_of_scope": "Out of scope"}
VERIFIED = ("pass", "fail", "accepted")
# States outside the coverage denominator: they are neither a failure nor a measurement.
EXCLUDED = ("not_applicable", "out_of_scope", "not_covered")
SEVERITIES = ["critical", "high", "medium", "low", "info"]
SOURCE_LABELS = {"api": "API", "api_phase2": "API (phase 2)", "pypi": "PyPI", "deployment": "deployment",
                 "scanner": "scanner", "host": "host", "config": "configuration", "database": "database",
                 "directory": "directory", "questionnaire": "questionnaire", "active_tests": "active tests"}
OUT_OF_SCOPE = {"deployment"}
EXCEPTION_FIELDS = ("reason", "owner", "expires")
LIST_SETTINGS = ("experimental_words", "unguarded_words", "approved_models", "experimental_teams", "unguarded_users",
                 "long_context_teams", "internal_domains", "log_callbacks")
NUMBER_SETTINGS = ("max_admins", "max_keys_per_admin", "unused_days", "rotation_days", "unguarded_key_max_days",
                   "cert_warning_days", "long_context_threshold", "compromised_list_max_age_days")
KNOWN_CONFIG_KEYS = frozenset(LIST_SETTINGS + NUMBER_SETTINGS + (
    "edition", "origin", "experimental_prefix", "bare_hostnames_are_internal", "user_models_limit_keys",
    "team_name_pattern", "extra_compromised_versions", "exceptions"))


class InvalidInput(ValueError):
    def __init__(self, what, problems):
        self.problems = problems
        super().__init__("%s is not valid:\n  - %s" % (what, "\n  - ".join(problems)))


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def file_sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ----------------------------------------------------------------- validation

def _severities(value):
    """[local, external] if the value resolves to a known severity in both contexts; None otherwise."""
    if isinstance(value, str):
        pair = [value, value]
    elif isinstance(value, dict):
        pair = [value.get("local"), value.get("external")]
    else:
        return None
    return pair if all(v in SEVERITIES for v in pair) else None


def _number(v, low=None, high=None):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    return (low is None or v >= low) and (high is None or v <= high)


def _check_advisories(advisories, where):
    """An advisory decides whether a host is reported as compromised, so each one must say where it comes from."""
    if not isinstance(advisories, list):
        return ["%s must be a list" % where]
    problems = []
    for i, a in enumerate(advisories):
        if not isinstance(a, dict):
            problems.append("%s[%d] must be an object" % (where, i))
            continue
        if a.get("version") is not None:
            if version_key(a["version"]) is None:
                problems.append("%s[%d]: unrecognizable version «%s»" % (where, i, a["version"]))
        elif a.get("from") is None and a.get("to") is None:
            problems.append("%s[%d]: give a «version» or a «from»/«to» range" % (where, i))
        elif any(a.get(k) is not None and version_key(a[k]) is None for k in ("from", "to")):
            problems.append("%s[%d]: unrecognizable version range" % (where, i))
        if not str(a.get("source") or "").startswith("https://"):
            problems.append("%s[%d]: «source» must be the https:// link of the advisory that confirms it" % (where, i))
        if not a.get("reason"):
            problems.append("%s[%d]: missing «reason»" % (where, i))
    return problems


def validate_catalog(cat):
    """Raise InvalidInput if the catalog would produce a wrong score. Return non-blocking warnings."""
    if not isinstance(cat, dict):
        raise InvalidInput("The catalog", ["it is not a JSON object"])
    problems = ["missing key «%s»" % k for k in ("version", "domains", "controls", "scoring") if k not in cat]

    s = cat.get("scoring")
    if not isinstance(s, dict):
        problems.append("«scoring» must be a JSON object")
        s = {}
    for field in ("points", "domain_cap"):
        table = s.get(field)
        if not isinstance(table, dict) or set(table) != set(SEVERITIES) or not all(_number(v, 0) for v in table.values()):
            problems.append("scoring.%s must give a number ≥ 0 for each severity: %s" % (field, ", ".join(SEVERITIES)))
    for field in ("max_score_with_critical", "min_coverage_for_grade", "min_coverage_above_c",
                  "max_score_low_coverage", "min_domain_coverage"):
        if not _number(s.get(field), 0, 100):
            problems.append("scoring.%s must be a number between 0 and 100" % field)

    raw_domains = cat.get("domains")
    if raw_domains is not None and not isinstance(raw_domains, list):
        problems.append("«domains» must be a list")
        raw_domains = []
    domains = set()
    for d in raw_domains or []:
        did = d.get("id") if isinstance(d, dict) else None
        if not did:
            problems.append("a domain has no id")
            continue
        if did in domains:
            problems.append("duplicate domain %s" % did)
        domains.add(did)
        if not _number(d.get("weight"), 0):
            problems.append("domain %s: «weight» must be a number ≥ 0" % did)
        if not d.get("name"):
            problems.append("domain %s: missing «name»" % did)

    raw_controls = cat.get("controls")
    if raw_controls is not None and not isinstance(raw_controls, list):
        problems.append("«controls» must be a list")
        raw_controls = []
    seen = set()
    for c in raw_controls or []:
        cid = c.get("id") if isinstance(c, dict) else None
        if not cid:
            problems.append("a control has no id")
            continue
        if cid in seen:
            problems.append("duplicate control %s" % cid)
        seen.add(cid)
        if c.get("domain") not in domains:
            problems.append("%s: domain «%s» does not exist" % (cid, c.get("domain")))
        if not c.get("title"):
            problems.append("%s: missing «title»" % cid)
        if c.get("source") not in SOURCE_LABELS:
            problems.append("%s: unknown source «%s» (valid: %s)" % (cid, c.get("source"), ", ".join(SOURCE_LABELS)))
        if _severities(c.get("severity")) is None:
            problems.append("%s: «severity» must be one of %s, or an object with «local» and «external»"
                            % (cid, "/".join(SEVERITIES)))
        if "severity_high" in c:
            if _severities(c["severity_high"]) is None:
                problems.append("%s: «severity_high» does not resolve to a severity in both contexts" % cid)
            if not _number(c.get("ratio_threshold"), 0, 1):
                problems.append("%s: «ratio_threshold» must be a number between 0 and 1" % cid)
        if c.get("edition") not in (None, "enterprise"):
            problems.append("%s: «edition» must be «enterprise» or be left out" % cid)
        if "global_cap" in c and not _number(c["global_cap"], 0, 100):
            problems.append("%s: «global_cap» must be a number between 0 and 100" % cid)
        if c.get("source") == "api" and cid not in CONTROLS and c.get("edition") != "enterprise":
            problems.append("%s: source «api» but controls.py has no check with that id (was it renumbered?)" % cid)

    warnings = ["Check %s in controls.py is not in the catalog and will not run." % cid
                for cid in sorted(set(CONTROLS) - seen)]
    cv = cat.get("compromised_versions")
    if cv is not None:
        problems += _check_advisories(cv.get("advisories") if isinstance(cv, dict) else None,
                                      "compromised_versions.advisories")
        if isinstance(cv, dict) and list_age_days(cv.get("updated"), dt.date.today()) is None:
            problems.append("compromised_versions.updated must be the YYYY-MM-DD date the list was last reviewed")
    if problems:
        raise InvalidInput("The catalog", problems)
    return warnings


def validate_config(cfg):
    if not isinstance(cfg, dict):
        raise InvalidInput("The configuration", ["it is not a JSON object"])
    problems = []
    if cfg.get("edition", "oss") not in ("oss", "enterprise"):
        problems.append("«edition» must be «oss» or «enterprise»")
    if cfg.get("origin") not in (None, "internal", "external"):
        problems.append("«origin» must be «internal», «external» or null")
    for key in LIST_SETTINGS:
        v = cfg.get(key)
        if v is not None and not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
            problems.append("«%s» must be a list of strings" % key)
    for key in NUMBER_SETTINGS:
        if key in cfg and not _number(cfg[key], 0):
            problems.append("«%s» must be a number ≥ 0" % key)
    for key in ("bare_hostnames_are_internal", "user_models_limit_keys"):
        if key in cfg and not isinstance(cfg[key], bool):
            problems.append("«%s» must be true or false" % key)
    if cfg.get("team_name_pattern") is not None:
        if not isinstance(cfg["team_name_pattern"], str):
            problems.append("«team_name_pattern» must be a regular expression string")
        elif cfg["team_name_pattern"]:
            try:
                re.compile(cfg["team_name_pattern"])
            except re.error as e:
                problems.append("«team_name_pattern» is not a valid regular expression: %s" % e)
    if cfg.get("extra_compromised_versions") is not None:
        problems += _check_advisories(cfg["extra_compromised_versions"], "extra_compromised_versions")
    if not isinstance(cfg.get("exceptions", {}), dict):
        problems.append("«exceptions» must be an object {control_id: {...}}")
    if problems:
        raise InvalidInput("The configuration", problems)


# ----------------------------------------------------------------- exceptions

def _iso_date(v):
    try:
        return dt.date.fromisoformat(str(v)[:10])
    except ValueError:
        return None


def exceptions(cfg, today):
    """Normalized exceptions: id -> {reason, owner, granted, expires, status, problem}."""
    out = {}
    for cid, v in (cfg.get("exceptions") or {}).items():
        if cid.startswith("_"):
            continue
        if isinstance(v, str):
            v = {"reason": v}
        if not isinstance(v, dict):
            out[cid] = {"status": "invalid", "problem": "unrecognized format"}
            continue
        e = {k: v.get(k) for k in ("reason", "owner", "granted", "expires")}
        missing = [k for k in EXCEPTION_FIELDS if not v.get(k)]
        expires = _iso_date(v["expires"]) if v.get("expires") else None
        if missing:
            e.update(status="invalid", problem="missing %s" % ", ".join(missing))
        elif expires is None:
            e.update(status="invalid", problem="«expires» is not a YYYY-MM-DD date")
        elif expires < today:
            e.update(status="expired", problem="expired on %s" % expires.isoformat())
        else:
            e.update(status="active", problem=None)
        out[cid] = e
    return out


def config_notices(catalog, cfg, today, warn_days=30):
    ids = {c["id"] for c in catalog["controls"]}
    notices = []
    for k in sorted(cfg):
        if not str(k).startswith("_") and k not in KNOWN_CONFIG_KEYS:
            notices.append("Unknown configuration key «%s» (ignored; check for typos)." % k)
    updated = (catalog.get("compromised_versions") or {}).get("updated")
    age, limit = list_age_days(updated, today), cfg.get("compromised_list_max_age_days", 30)
    if age is not None and age > limit:
        notices.append("The list of compromised LiteLLM versions was last reviewed on %s, %d days ago: check the LiteLLM "
                       "security advisories and update compromised_versions in the catalog." % (updated, age))
    for cid, e in sorted(exceptions(cfg, today).items()):
        if cid not in ids:
            notices.append("Exception %s does not match any control in the catalog." % cid)
        elif e["status"] == "invalid":
            notices.append("Exception %s is not applied: %s (required: %s)." % (cid, e["problem"], ", ".join(EXCEPTION_FIELDS)))
        elif e["status"] == "expired":
            notices.append("Exception %s %s (owner: %s): the failure counts again." % (cid, e["problem"], e["owner"]))
        elif (_iso_date(e["expires"]) - today).days <= warn_days:
            notices.append("Exception %s expires on %s (owner: %s): review it." % (cid, e["expires"], e["owner"]))
    return notices


def _apply_exception(r, exc):
    if not exc:
        return
    r["exception"] = exc
    if exc["status"] == "active":
        r["state"] = "accepted"
        r["detail"] += " Risk accepted by %s on %s, valid until %s: %s" % (
            exc["owner"], exc.get("granted") or "an unrecorded date", exc["expires"], exc["reason"])
    elif exc["status"] == "expired":
        r["detail"] += " The recorded exception %s (owner: %s); the failure counts again." % (exc["problem"], exc["owner"])
    else:
        r["detail"] += " An exception is recorded but not applied: %s." % exc["problem"]


# ----------------------------------------------------------------- evaluation

def _by_context(value, local):
    pair = _severities(value)
    return pair[0 if local else 1] if pair else None


def _not_covered(r, reason, detail):
    r.update(state="not_covered", not_covered_reason=reason, detail=detail)


def evaluate(catalog, evidence, cfg, sources=("api",), now=None, on_control=None):
    ctx = Context(evidence, cfg, catalog, now)
    edition = cfg.get("edition", "oss")
    excs = exceptions(cfg, ctx.now.date())
    results = []
    for c in catalog["controls"]:
        r = {"id": c["id"], "domain": c["domain"], "title": c["title"], "source": c["source"],
             "why": c.get("why", ""), "recommendation": c.get("recommendation", ""), "evidence": [], "severity": None}
        phase = c.get("phase", 1)
        if c.get("edition") == "enterprise" and edition != "enterprise":
            r.update(state="not_applicable", detail=c.get("oss_alternative") or "LiteLLM Enterprise feature.",
                     enterprise=True)
        elif c.get("not_applicable_if_local") and ctx.local:
            r.update(state="not_applicable", detail="All models are local.")
        elif c["source"] in OUT_OF_SCOPE:
            r.update(state="out_of_scope", detail="Depends on the deployment, which is outside the scope of this audit.")
        elif c["source"] == "questionnaire":
            _not_covered(r, "questionnaire", "Answered in the auditor's questionnaire, not through the API.")
        elif c["source"] == "api_phase2":
            _not_covered(r, "phase_2", "Will be read through the API in phase 2 (spend log analysis).")
        elif phase > 1:
            _not_covered(r, "phase_%s" % phase, "Planned for phase %s; this version does not check it.%s"
                         % (phase, (" " + c["oss_alternative"]) if c.get("oss_alternative") else ""))
        elif c["source"] not in sources:
            _not_covered(r, "source_not_queried", "Needs the «%s» source, which this version does not query."
                         % SOURCE_LABELS.get(c["source"], c["source"]))
        elif c["id"] not in CONTROLS:
            _not_covered(r, "enterprise_no_check", "LiteLLM Enterprise features are not checked in this version.")
        else:
            try:
                res = CONTROLS[c["id"]](ctx)
            except Exception as e:  # a broken control must not stop the audit
                res = not_verified("Evaluation error: %s: %s" % (type(e).__name__, e))
            if res.get("state") not in STATES:
                res = not_verified("The check returned an unknown state: %s" % res.get("state"))
            r["state"], r["detail"], r["evidence"] = res["state"], res.get("detail", ""), res.get("evidence") or []
            if res["state"] == "fail":
                severity = res.get("severity") if res.get("severity") in SEVERITIES else _by_context(c["severity"], ctx.local)
                ratio = res.get("ratio")
                if ratio is not None and c.get("severity_high") and ratio >= c.get("ratio_threshold", 2):
                    severity = _by_context(c["severity_high"], ctx.local)
                if severity is None:
                    r["detail"] += " [The catalog severity is not valid; «medium» is used.]"
                    severity = "medium"
                r["severity"] = severity
                if res.get("title"):
                    r["finding_title"] = res["title"]
                _apply_exception(r, excs.get(c["id"]))
        results.append(r)
        if on_control:
            on_control(len(results), len(catalog["controls"]), r)
    return results, ctx


def grade(n):
    if n is None:
        return "—"
    return "A" if n >= 90 else "B" if n >= 75 else "C" if n >= 60 else "D" if n >= 40 else "F"


def score(catalog, results):
    s = catalog["scoring"]
    points, cap = s["points"], s["domain_cap"]
    by_id = {c["id"]: c for c in catalog["controls"]}
    domains = {}
    for d in catalog["domains"]:
        rs = [r for r in results if r["domain"] == d["id"]]
        verified = [r for r in rs if r["state"] in VERIFIED]
        applicable = [r for r in rs if r["state"] not in EXCLUDED]
        failures = [r for r in rs if r["state"] == "fail"]
        value = None
        if verified:
            deduction = sum(min(sum(points[sv] for r in failures if r["severity"] == sv), cap[sv]) for sv in SEVERITIES)
            value = max(0, round(100 - deduction))
        coverage = round(100 * len(verified) / len(applicable)) if applicable else None
        domains[d["id"]] = {"name": d["name"], "weight": d["weight"], "score": value, "verified": len(verified),
                            "applicable": len(applicable), "total": len(rs), "failures": len(failures),
                            "coverage": coverage,
                            "provisional": value is not None and (coverage or 0) < s["min_domain_coverage"]}
    rated = [d for d in domains.values() if d["score"] is not None]
    weight = sum(d["weight"] for d in rated)
    mean = round(sum(d["score"] * d["weight"] for d in rated) / weight) if weight else 0
    verified = sum(d["verified"] for d in domains.values())
    applicable = sum(d["applicable"] for d in domains.values())
    coverage = round(100 * verified / applicable) if applicable else 0

    caps = []
    for r in results:
        c = by_id.get(r["id"], {})
        if r["state"] == "fail" and c.get("global_cap") is not None:
            value = round(c["global_cap"])
            caps.append({"value": value, "kind": "control", "controls": [r["id"]],
                         "message": ("Score capped at %d by the failure of %s (%s). %s" % (
                             value, r["id"], r.get("finding_title") or r["title"], c.get("cap_message", ""))).strip()})
    critical = [r["id"] for r in results if r["state"] == "fail" and r["severity"] == "critical"]
    if critical:
        value = round(s["max_score_with_critical"])
        caps.append({"value": value, "kind": "critical", "controls": critical,
                     "message": "Score capped at %d because there is at least one critical failure (%s)."
                                % (value, ", ".join(critical))})
    if coverage < s["min_coverage_above_c"]:
        value = round(s["max_score_low_coverage"])
        caps.append({"value": value, "kind": "coverage", "controls": [],
                     "message": "Score capped at %d: only %d %% of the applicable controls were verified (%d %% is "
                                "needed for more)." % (value, coverage, s["min_coverage_above_c"])})
    final, applied = mean, None
    if caps:
        lowest = min(caps, key=lambda c: c["value"])
        if lowest["value"] < mean:
            applied = lowest
            final = lowest["value"]
    if coverage < s["min_coverage_for_grade"]:
        final = None
        applied = {"value": None, "kind": "no_grade", "controls": [],
                   "message": "No grade: only %d %% of the applicable controls were verified (minimum %d %%). Check the "
                              "collection issues." % (coverage, s["min_coverage_for_grade"])}

    # A domain with nothing verified is either a collection failure or questionnaire-only
    # work; only the former makes the score provisional.
    unverified, questionnaire = [], []
    for did, d in domains.items():
        if d["verified"]:
            continue
        if d["applicable"]:
            unverified.append(d["name"])
        else:
            uncovered = [r for r in results if r["domain"] == did and r["state"] == "not_covered"]
            if uncovered and all(by_id.get(r["id"], {}).get("source") == "questionnaire" for r in uncovered):
                questionnaire.append(d["name"])

    return {"score": final, "mean_without_caps": mean, "grade": grade(final), "coverage": coverage,
            "verified": verified, "applicable": applicable, "cap": applied,
            "provisional": bool(unverified) and final is not None, "unverified_domains": unverified,
            "questionnaire_domains": questionnaire,
            "not_covered": dict(Counter(r["source"] for r in results if r["state"] == "not_covered")),
            "domains": domains,
            "states": {st: sum(1 for r in results if r["state"] == st) for st in STATES},
            "severities": {sv: sum(1 for r in results if r["state"] == "fail" and r["severity"] == sv) for sv in SEVERITIES}}


# ----------------------------------------------------------------- comparison

COMPARISON_GROUPS = ("new_failures", "first_verified", "fixed", "accepted", "no_longer_verified", "other")


def compare(catalog, results, previous, meta=None):
    """State changes against an earlier audit. Each change is (current result, previous state)."""
    meta = meta or {}
    origin_dependent = {c["id"] for c in catalog["controls"] if c.get("depends_on_origin")}
    origin_changed = previous.get("origin") != meta.get("origin")
    before = {r["id"]: r for r in previous.get("controls") or [] if isinstance(r, dict) and "id" in r}
    out = {g: [] for g in COMPARISON_GROUPS}
    without_state = 0
    for r in results:
        p = before.get(r["id"])
        if not p:
            continue
        old, new = p.get("state"), r["state"]
        if not old:
            without_state += 1
            continue
        if old == new:
            continue
        if origin_changed and r["id"] in origin_dependent:
            group = "other"
        elif new == "fail":
            group = "first_verified" if old in ("not_verified", "not_covered") else "new_failures"
        elif new == "accepted" and old == "fail":
            group = "accepted"
        elif new == "pass" and old in ("fail", "accepted"):
            group = "fixed"
        elif new == "not_verified" and old in VERIFIED:
            group = "no_longer_verified"
        else:
            group = "other"
        out[group].append((r, old))

    notices = []
    if without_state:
        notices.append("%s of the earlier audit %s no state and %s left out of the comparison." % (
            plural(without_state, "control", "controls"), "has" if without_state == 1 else "have",
            "is" if without_state == 1 else "are"))
    if previous.get("url") and meta.get("url") and previous["url"] != meta["url"]:
        notices.append("The earlier audit is of another instance (%s); the comparison may not be meaningful."
                       % previous["url"])
    if origin_changed:
        notices.append("The earlier audit ran from %s and this one from %s: any change to a control that depends on "
                       "the vantage point (%s) is listed under other changes, never as fixed or new." % (
                           previous.get("origin") or "an unstated origin", meta.get("origin") or "an unstated origin",
                           ", ".join(sorted(origin_dependent)) or "none"))
    run_before, run_now = previous.get("run") or {}, meta.get("run") or {}
    cat_before, cat_now = run_before.get("catalog") or {}, run_now.get("catalog") or {}
    if cat_before.get("sha256") != cat_now.get("sha256"):
        notices.append("The catalog changed (version %s → %s): severities, weights or controls may differ."
                       % (cat_before.get("version"), cat_now.get("version")))
    if (run_before.get("config") or {}).get("sha256") != (run_now.get("config") or {}).get("sha256"):
        notices.append("The audit configuration changed (thresholds, lists or exceptions).")
    flags_before, flags_now = run_before.get("flags") or {}, run_now.get("flags") or {}
    changed = ["%s: %s → %s" % (k, flags_before.get(k), flags_now.get(k))
               for k in sorted(set(flags_before) | set(flags_now)) if flags_before.get(k) != flags_now.get(k)]
    if changed:
        notices.append("Different run options: %s." % "; ".join(changed))
    score_before = previous.get("score") or {}
    out.update(previous_date=previous.get("date"), previous_score=score_before.get("score"),
               previous_coverage=score_before.get("coverage"), notices=notices)
    return out
