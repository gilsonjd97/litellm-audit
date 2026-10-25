"""Self-contained HTML report: one UTF-8 file, no JavaScript and no external resources."""

import datetime as dt
import html

from .controls import litellm_version, real_type
from .text import plural
from .engine import COMPARISON_GROUPS, SEVERITIES, SOURCE_LABELS, STATE_LABELS

SEVERITY_LABELS = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
SEVERITY_ACTION = {"critical": "fix now", "high": "fix this month", "medium": "improve this quarter",
                   "low": "review", "info": "keep in mind"}
STATE_COUNT = {"pass": "passed", "not_verified": "not verified", "not_covered": "not covered",
               "not_applicable": "not applicable", "out_of_scope": "out of scope", "accepted": "accepted"}
TYPE_LABELS = {"stt": "Transcription", "tts": "Speech synthesis", "embedding": "Embeddings", "chat": "Chat",
               "completion": "Text"}
COMPARISON_TITLES = {"new_failures": "New failures",
                     "first_verified": "Failures found for the first time (could not be verified before)",
                     "fixed": "Fixed",
                     "accepted": "Accepted as risk since the earlier audit (not fixed)",
                     "no_longer_verified": "No longer verifiable (check version or permissions)",
                     "other": "Other state changes"}


def e(x):
    return html.escape("" if x is None else str(x), quote=True)


def color(n):
    if n is None:
        return "var(--muted)"
    return "var(--ok)" if n >= 75 else "var(--warn)" if n >= 50 else "var(--bad)"


def moment(ev):
    """Capture instant in UTC: the same for the report, the JSON files and the file names."""
    try:
        f = dt.datetime.fromisoformat(str((ev.get("meta") or {}).get("date")).replace("Z", "+00:00"))
        return f.astimezone(dt.UTC) if f.tzinfo else f.replace(tzinfo=dt.UTC)
    except ValueError:
        return dt.datetime.now(dt.UTC)


def state_chip(r):
    if r["state"] == "fail":
        sev = r["severity"] if r["severity"] in SEVERITY_LABELS else "medium"
        return "<span class='chip s-%s'>%s</span>" % (sev, SEVERITY_LABELS[sev])
    return "<span class='chip e-%s'>%s</span>" % (r["state"], STATE_LABELS[r["state"]])


def failure_card(r):
    evidence = ""
    if r["evidence"]:
        evidence = "<details><summary>Evidence (%d)</summary><ul>%s</ul></details>" % (
            len(r["evidence"]), "".join("<li><code>%s</code></li>" % e(x) for x in r["evidence"]))
    return ("<article class='f sv-%s'><div class='fh'>%s<span class='cid'>%s</span><h4>%s</h4></div>"
            "<p>%s</p><p class='muted'>%s</p><p><strong>What to do (%s):</strong> %s</p>%s</article>") % (
        r["severity"], state_chip(r), e(r["id"]), e(r.get("finding_title") or r["title"]),
        e(r["detail"]), e(r["why"]), SEVERITY_ACTION.get(r["severity"], ""), e(r["recommendation"]), evidence)


def access_table(ctx, cfg):
    if not ctx.models or ctx.keys is None or ctx.teams is None:
        return "<p class='muted'>Cannot be computed: models, keys or teams are missing.</p>"
    rows = []
    for m in sorted(ctx.models, key=lambda x: str(x.get("model_name"))):
        name = m["model_name"]
        marks = ["<span class='chip e-not_applicable'>%s</span>" % ("Local" if m.get("is_local") else "External")]
        if m.get("unguarded"):
            marks.append("<span class='chip s-critical'>No guardrails</span>")
        elif m.get("experimental"):
            marks.append("<span class='chip s-medium'>Experimental</span>")
        size = m.get("context")
        if size and size >= cfg.get("long_context_threshold", 200000):
            marks.append("<span class='chip s-low'>Context %sk</span>" % (size // 1000))
        exp = ctx.exposure(name)
        kind = real_type(m)
        rows.append("<tr><td><code>%s</code><div class='muted small'>%s</div></td><td>%s</td><td>%s</td>"
                    "<td class='num'>%d</td><td class='num'>%d</td><td class='num %s'>%d</td></tr>" % (
                        e(name), e(m.get("underlying")), e(TYPE_LABELS.get(kind or "", kind or "—")), " ".join(marks),
                        len(ctx.teams_with_access(name)), len(exp["explicit"]), "warn" if exp["wildcard"] else "",
                        len(exp["wildcard"])))
    return ("<div class='tw'><table><thead><tr><th>Alias / model</th><th>Type</th><th>Marks</th>"
            "<th class='num'>Teams</th><th class='num'>Explicit keys</th><th class='num'>Wildcard keys</th>"
            "</tr></thead><tbody>%s</tbody></table></div><p class='muted small'>«Wildcard» means the key reaches the "
            "model because it or its team has access to every model, not because it was granted. Computed with "
            "LiteLLM's documented rules (intersection of key and team; empty list = all models). Marks come from the "
            "API only: local or external from api_base; experimental or without guardrails from model_info fields or "
            "words in the name; context from max_input_tokens.</p>") % "".join(rows)


def _list_box(title, anchor, items, intro):
    if not items:
        return ""
    return ("<h2 id='%s'>%s</h2><div class='box'><p class='muted' style='margin-top:0'>%s</p><ul>%s</ul></div>"
            % (anchor, e(title), e(intro), "".join("<li>%s</li>" % x for x in items)))


def _comparison(c):
    def rows(pairs):
        return "".join("<li>%s <strong>%s</strong> %s <span class='muted small'>(before: %s)</span></li>" % (
            state_chip(r), e(r["id"]), e(r["title"]), e(STATE_LABELS.get(before, before).lower()))
            for r, before in pairs) or "<li class='muted'>None</li>"
    always = ("new_failures", "fixed")
    blocks = "".join("<h4>%s</h4><ul>%s</ul>" % (e(COMPARISON_TITLES[g]), rows(c[g]))
                     for g in COMPARISON_GROUPS if g in always or c[g])
    notices = "".join("<p class='cap'>%s</p>" % e(n) for n in c.get("notices") or [])
    return ("<h2 id='changes'>Changes since the earlier audit</h2><div class='box'>%s<p>Earlier audit: %s · score %s · "
            "coverage %s %%</p>%s</div>") % (
        notices, e(c["previous_date"]), e("no grade" if c["previous_score"] is None else c["previous_score"]),
        e(c["previous_coverage"]), blocks)


def render(catalog, results, sc, ctx, cfg, ev, comparison=None, notices=None):
    meta = ev.get("meta") or {}
    run = meta.get("run") or {}
    flags = run.get("flags") or {}
    when = moment(ev).strftime("%Y-%m-%d %H:%M") + " UTC"
    tool = str(meta.get("tool", "litellm-audit")).split(" ")[0]
    value = sc["score"]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    failures = sorted([r for r in results if r["state"] == "fail"], key=lambda r: (order.get(r["severity"], 9), r["id"]))
    priority = [r for r in failures if r["severity"] in ("critical", "high")]

    domain_cards, sections = [], []
    for d in catalog["domains"]:
        dd = sc["domains"][d["id"]]
        n = dd["score"]
        coverage = "%d of %d verified" % (dd["verified"], dd["applicable"]) if dd["applicable"] else "nothing to verify"
        if dd.get("provisional"):
            coverage += " · provisional"
        domain_cards.append("<a class='dom' href='#%s'><div class='dn'>%s</div><div class='ds' style='color:%s'>%s</div>"
                            "<div class='bar'><span style='width:%s%%;background:%s'></span></div>"
                            "<div class='dm'>%s · %s</div></a>" % (
                                d["id"], e(d["name"]), color(n), "—" if n is None else n, n or 0, color(n),
                                coverage, plural(dd["failures"], "failure", "failures")))
        rest = [r for r in results if r["domain"] == d["id"] and r["state"] != "fail"]
        rows = "".join("<tr><td>%s</td><td><span class='cid'>%s</span></td><td>%s<div class='muted small'>%s</div></td>"
                       "<td class='muted small'>%s</td></tr>" % (
                           state_chip(r), e(r["id"]), e(r["title"]), e(r["detail"]),
                           e(SOURCE_LABELS.get(r["source"], r["source"]))) for r in rest)
        sections.append("<section id='%s'><h3>%s <span class='score' style='color:%s'>%s</span></h3>%s%s</section>" % (
            d["id"], e(d["name"]), color(n), "—" if n is None else "%s/100" % n,
            "".join(failure_card(r) for r in failures if r["domain"] == d["id"]),
            ("<div class='tw'><table class='ctl'><tbody>%s</tbody></table></div>" % rows) if rows else ""))

    enterprise = "".join("<li><strong>%s</strong> (%s). %s</li>" % (e(r["title"]), e(r["id"]), e(r["detail"]))
                         for r in results if r.get("enterprise")) or "<li>None</li>"

    issues = _list_box("Collection issues", "issues",
                       ["<strong>%s</strong>: %s" % (e(k), e(v)) for k, v in sorted((ev.get("errors") or {}).items())],
                       "What could not be read completely from the API. The controls that depend on it are «Not "
                       "verified» and lower the coverage; they were not taken as passed.")
    notes = _list_box("Notes", "notes",
                      ["<strong>%s</strong>: %s" % (e(k), e(v)) for k, v in sorted((ev.get("notices") or {}).items())]
                      + [e(n) for n in notices or []],
                      "Information about how the data was read and about the configuration. Nothing here lowers "
                      "the score.")

    ver, ver_source = litellm_version(ev)
    inventory = [("LiteLLM version", "%s (%s)" % (ver, ver_source) if ver else "not detected"),
                 ("Keys (active / total)", "%d / %d" % (len(ctx.active), len(ctx.keys)) if ctx.keys is not None else "—"),
                 ("Users", len(ctx.users) if ctx.users is not None else "—"),
                 ("Administrators", len(ctx.admins) if ctx.users is not None else "—"),
                 ("Teams", len(ctx.teams) if ctx.teams is not None else "—"),
                 ("Model deployments", len(ctx.models) if ctx.models is not None else "—"),
                 ("Guardrails", len(ev["guardrails"]) if ev.get("guardrails") is not None else "—"),
                 ("Edition", "Enterprise" if cfg.get("edition") == "enterprise" else "Free (open source)"),
                 ("Models (by api_base)", ("All local" if ctx.local else "External or mixed") if ctx.models else "—")]
    inventory_html = "".join("<div class='iv'><span>%s</span><strong>%s</strong></div>" % (e(a), e(b)) for a, b in inventory)

    caps = "<p class='cap'>%s</p>" % e(sc["cap"]["message"]) if sc.get("cap") else ""
    if sc.get("provisional"):
        caps += ("<p class='cap'>Provisional score: domains with no verified control: %s.</p>"
                 % e(", ".join(sc["unverified_domains"])))
    if sc.get("questionnaire_domains"):
        caps += ("<p class='muted small'>Pending the questionnaire (the tool cannot answer it; it does not lower "
                 "the coverage but stays out of the score): %s.</p>" % e(", ".join(sc["questionnaire_domains"])))
    sev, states = sc["severities"], sc["states"]
    severity_chips = "".join("<span class='chip s-%s'>%d %s</span>" % (s, sev[s], s)
                             for s in SEVERITIES if s != "info" and sev[s])
    state_chips = "".join("<span class='chip e-%s'>%d %s</span>" % (k, states[k], STATE_COUNT[k])
                          for k in ("pass", "not_verified", "not_covered", "not_applicable", "out_of_scope", "accepted")
                          if states[k])
    findings = sum(sev[s] for s in SEVERITIES if s != "info")
    kpis = [("Verified", "%d of %d" % (sc["verified"], sc["applicable"]), "coverage %s %%" % sc["coverage"]),
            ("Findings", str(findings), "%d critical · %d high" % (sev["critical"], sev["high"])
             if sev["critical"] + sev["high"] else "none critical or high"),
            ("Not verified", str(states["not_verified"]), "need another pass"),
            ("Not evaluated", str(states["not_covered"] + states["out_of_scope"]),
             "%d not covered · %d out of scope" % (states["not_covered"], states["out_of_scope"]))]
    kpis_html = "".join("<div class='kpi'><span>%s</span><b>%s</b><span>%s</span></div>" % (e(a), e(b), e(c))
                        for a, b, c in kpis)

    uncovered = [r for r in results if r["state"] == "not_covered"]
    scope = ""
    if uncovered:
        groups = {}
        for r in uncovered:
            groups.setdefault(r["source"], []).append(r["id"])
        items = "".join("<li><strong>%s</strong> · %s: <span class='cid'>%s</span></li>" % (
            e(SOURCE_LABELS.get(s, s)), plural(len(ids), "control", "controls"), e(", ".join(ids)))
            for s, ids in sorted(groups.items(), key=lambda x: (-len(x[1]), x[0])))
        scope = ("<h2 id='scope'>What this version does not cover</h2><div class='box'><p class='muted' "
                 "style='margin-top:0'>%d of the %d catalog controls need a source this version does not query. "
                 "They count neither in the score nor in the coverage, and they do not mean the installation fails "
                 "them: they mean they were not looked at here.</p><ul>%s</ul></div>") % (len(uncovered), len(results), items)

    banner = ""
    if flags.get("insecure"):
        banner += ("<p class='banner'>Run with <code>--insecure</code>: the proxy certificate was not verified, so "
                   "nothing guarantees the answers came from the audited proxy. D2.07 stays not verified.</p>")
    if flags.get("pseudonymize"):
        banner += "<p class='muted small'>E-mail addresses were replaced by stable pseudonyms (anon-…).</p>"

    links = [("summary", "Summary"), ("domains", "Domains"), ("actions", "Actions")]
    links += [(a, t) for a, t, present in (("issues", "Issues", issues), ("changes", "Changes", comparison)) if present]
    links += [("access", "Access"), ("controls", "Controls")]
    links += [("scope", "Scope")] if scope else []
    links += [("notes", "Notes")] if notes else []
    links += [("enterprise", "Enterprise"), ("inventory", "Inventory")]
    nav = "".join("<a href='#%s'>%s</a>" % (a, e(t)) for a, t in links)

    actions = "".join("<li>%s <span class='cid'>%s</span> <strong>%s</strong><div class='muted small'>%s</div></li>" % (
        state_chip(r), e(r["id"]), e(r.get("finding_title") or r["title"]), e(r["detail"]))
        for r in priority) or "<li>No critical or high failures.</li>"
    catalog_info = run.get("catalog") or {}

    return TEMPLATE.format(
        url=e(meta.get("url")), when=e(when), tool=e(tool), origin=e(meta.get("origin") or "not stated"),
        version=e(ver or "not detected"), score="—" if value is None else value, color=color(value),
        degrees=0 if value is None else value * 3.6,
        grade=("No grade · coverage %s %%" % sc["coverage"]) if value is None
        else ("Grade <b>%s</b> · coverage %s %%" % (e(sc["grade"]), sc["coverage"])),
        kpis=kpis_html, severity_chips=severity_chips, state_chips=state_chips, caps=caps, nav=nav, banner=banner,
        domains="".join(domain_cards), actions=actions, issues=issues,
        comparison=_comparison(comparison) if comparison else "", access=access_table(ctx, cfg),
        sections="".join(sections), scope=scope, notes=notes, enterprise=enterprise, inventory=inventory_html,
        catalog=e("catalog %s" % (catalog_info.get("version") or catalog.get("version"))))


TEMPLATE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LiteLLM audit</title><style>
:root{{--bg:#f5f6fa;--bg2:#eef0f6;--card:#fff;--ink:#111827;--muted:#5b6474;--line:#e4e7ee;--accent:#4f46e5;--accent2:#7c3aed;--soft:#eef2ff;
--ok:#0f7b46;--warn:#a14a08;--bad:#c02626;--shadow:0 1px 2px rgba(16,24,40,.04),0 10px 30px -18px rgba(16,24,40,.28);--r:16px;
--c1:#9f1239;--c1b:#ffe4e6;--c2:#9a3412;--c2b:#ffedd5;--c3:#854d0e;--c3b:#fef9c3;--c4:#1e40af;--c4b:#dbeafe;--c5:#475467;--c5b:#f2f4f7;--okb:#dcfce7;
--b1:#c02626;--b2:#ea580c;--b3:#ca8a04;--b4:#2563eb}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0b0d12;--bg2:#141821;--card:#11141b;--ink:#e8ecf3;--muted:#98a2b3;--line:#232936;--accent:#8b8cf7;--accent2:#a78bfa;--soft:#1b1f31;
--ok:#4ade80;--warn:#fbbf24;--bad:#fb7185;--shadow:0 1px 2px rgba(0,0,0,.4),0 12px 30px -18px rgba(0,0,0,.7);
--c1:#fda4af;--c1b:#3b1220;--c2:#fdba74;--c2b:#3b1d0c;--c3:#fde047;--c3b:#33290d;--c4:#93c5fd;--c4b:#12233f;--c5:#cbd5e1;--c5b:#1c212c;--okb:#0d2e1d;
--b1:#fb7185;--b2:#fb923c;--b3:#facc15;--b4:#60a5fa}}}}
*{{box-sizing:border-box}}html{{scroll-behavior:smooth}}[id]{{scroll-margin-top:84px}}
body{{margin:0;background:var(--bg);color:var(--ink);font:15.5px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}}
a{{color:var(--accent)}}code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;background:var(--bg2);padding:1px 5px;border-radius:5px}}
.top{{position:sticky;top:0;z-index:20;display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;padding:10px 22px;background:var(--card);border-bottom:1px solid var(--line)}}
.brand{{display:flex;align-items:center;gap:9px;font-weight:700;letter-spacing:-.02em;font-size:14.5px}}
.dot{{width:9px;height:9px;border-radius:50%;background:linear-gradient(135deg,var(--accent),var(--accent2));box-shadow:0 0 0 4px var(--soft)}}
.brand small{{font-weight:500;color:var(--muted);letter-spacing:0}}
.nav{{display:flex;gap:2px;flex-wrap:wrap}}.nav a{{font-size:13px;color:var(--muted);text-decoration:none;padding:6px 10px;border-radius:9px;transition:background .15s,color .15s}}
.nav a:hover,.nav a:focus-visible{{background:var(--soft);color:var(--accent);outline:none}}
.wrap{{max-width:1120px;margin:0 auto;padding:34px 20px 80px}}
h1{{font-size:clamp(24px,2.6vw,31px);line-height:1.2;letter-spacing:-.028em;margin:0 0 8px;font-weight:750}}
h2{{font-size:19.5px;letter-spacing:-.015em;margin:44px 0 14px;font-weight:700}}
.score{{font-size:14px;font-weight:700;font-variant-numeric:tabular-nums;padding:2px 9px;border-radius:999px;background:var(--bg);white-space:nowrap}}
h3{{font-size:17px;letter-spacing:-.01em;margin:0 0 12px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}}
h4{{margin:0;font-size:15px;font-weight:650}}
.muted{{color:var(--muted)}}.small{{font-size:12.5px}}.meta{{color:var(--muted);font-size:13.5px;display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center}}
.meta b{{color:var(--ink);font-weight:600}}
.banner{{background:var(--c1b);color:var(--c1);border-radius:12px;padding:10px 14px;margin:16px 0 0;font-size:14px}}
.hero{{display:grid;grid-template-columns:210px 1fr;gap:30px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:26px 28px;margin:22px 0 8px;box-shadow:var(--shadow)}}
.ring{{width:180px;height:180px;border-radius:50%;display:grid;place-items:center;background:conic-gradient({color} {degrees}deg,var(--bg2) 0);position:relative}}
.ring::after{{content:"";position:absolute;inset:11px;border-radius:50%;background:var(--card);box-shadow:inset 0 0 0 1px var(--line)}}
.ring div{{position:relative;z-index:1;text-align:center}}.ring b{{font-size:48px;line-height:1;letter-spacing:-.04em;font-weight:750;display:block}}
.ring small{{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}}
.grade{{font-size:13.5px;font-weight:600}}.grade b{{color:var(--accent)}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:10px;margin:16px 0 6px}}
.kpi{{background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:11px 13px}}
.kpi b{{display:block;font-size:21px;letter-spacing:-.025em;line-height:1.25;font-weight:700}}
.kpi span{{font-size:11.5px;color:var(--muted);display:block;margin-top:1px}}
.chips{{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0 4px}}
.chip{{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11.5px;font-weight:650;white-space:nowrap;letter-spacing:.01em}}
.s-critical{{background:var(--c1b);color:var(--c1)}}.s-high{{background:var(--c2b);color:var(--c2)}}.s-medium{{background:var(--c3b);color:var(--c3)}}.s-low{{background:var(--c4b);color:var(--c4)}}.s-info{{background:var(--c5b);color:var(--c5)}}
.e-pass{{background:var(--okb);color:var(--ok)}}.e-not_verified{{background:var(--c5b);color:var(--warn)}}.e-not_covered,.e-not_applicable,.e-out_of_scope{{background:var(--c5b);color:var(--muted)}}.e-accepted{{background:var(--c4b);color:var(--c4)}}
.cap{{color:var(--c1);font-size:13.5px;font-weight:600;margin:10px 0 0;padding:9px 12px;background:var(--c1b);border-radius:10px}}
.doms{{display:grid;grid-template-columns:repeat(auto-fit,minmax(196px,1fr));gap:12px}}
.dom{{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:15px;color:inherit;text-decoration:none;transition:transform .16s,border-color .16s,box-shadow .16s}}
.dom:hover,.dom:focus-visible{{transform:translateY(-2px);border-color:var(--accent);box-shadow:var(--shadow);outline:none}}
.dn{{font-size:12.5px;font-weight:600;color:var(--muted);min-height:36px;line-height:1.4}}
.ds{{font-size:29px;font-weight:750;letter-spacing:-.03em;line-height:1.15}}
.dm{{font-size:11.5px;color:var(--muted);margin-top:2px}}
.bar{{height:5px;background:var(--bg2);border-radius:99px;overflow:hidden;margin:9px 0 7px}}.bar span{{display:block;height:100%;border-radius:99px}}
section,.box{{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:20px 22px;margin-bottom:14px;box-shadow:var(--shadow)}}
.box ul{{margin:8px 0 0;padding-left:0;list-style:none}}.box li{{padding:7px 0;border-bottom:1px solid var(--line)}}.box li:last-child{{border:0;padding-bottom:0}}
.f{{border:1px solid var(--line);border-left:4px solid var(--line);padding:13px 16px;margin:12px 0;background:var(--bg);border-radius:12px}}.f p{{margin:7px 0}}.f p:last-child{{margin-bottom:0}}
.fh{{display:flex;gap:9px;align-items:center;flex-wrap:wrap;margin-bottom:2px}}
.sv-critical{{border-left-color:var(--b1)}}.sv-high{{border-left-color:var(--b2)}}.sv-medium{{border-left-color:var(--b3)}}.sv-low{{border-left-color:var(--b4)}}
.cid{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:var(--muted);background:var(--bg2);padding:1px 6px;border-radius:5px}}
details{{margin-top:8px}}summary{{cursor:pointer;color:var(--accent);font-size:12.5px;font-weight:600}}details ul{{margin:6px 0 0;padding-left:18px}}details li{{padding:2px 0;border:0}}
.tw{{overflow-x:auto;margin:0 -4px}}table{{width:100%;border-collapse:collapse;font-size:13.5px}}
th,td{{text-align:left;padding:10px 11px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{font-size:11.5px;color:var(--muted);font-weight:650;text-transform:uppercase;letter-spacing:.05em;background:var(--bg);white-space:nowrap}}
tbody tr:hover{{background:var(--bg)}}tbody tr:last-child td{{border-bottom:0}}
.num{{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}}td.warn{{color:var(--bad);font-weight:700}}
table.ctl td:first-child{{width:132px}}table.ctl td{{font-size:13px}}
.iv{{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid var(--line);padding:8px 0;gap:12px}}
.iv:last-child{{border:0}}.iv span{{color:var(--muted);font-size:13px}}.iv strong{{font-weight:650;text-align:right}}
.inv{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:0 30px}}
.lead{{font-size:13px;color:var(--muted);margin:6px 0 0;max-width:62ch}}
footer{{color:var(--muted);font-size:12px;margin-top:40px;padding-top:14px;border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}}
@media (max-width:720px){{.hero{{grid-template-columns:1fr;justify-items:center;text-align:center;gap:18px}}.kpis{{width:100%}}.chips{{justify-content:center}}.lead{{margin-inline:auto}}.top{{position:static}}}}
@media (prefers-reduced-motion:reduce){{*{{transition:none!important;scroll-behavior:auto!important}}}}
@media print{{.top,.nav{{display:none}}body{{background:#fff}}section,.box,.hero,.dom{{box-shadow:none;border-color:#ccc;break-inside:avoid}}}}
</style></head><body>
<header class="top"><div class="brand"><span class="dot"></span>LiteLLM audit <small>· {tool}</small></div>
<nav class="nav">{nav}</nav></header>
<div class="wrap">
<h1>Security and governance of the LLM proxy</h1>
<div class="meta"><span>Instance <b><code>{url}</code></b></span><span>LiteLLM <b>{version}</b></span><span>{when}</span><span>Origin <b>{origin}</b></span></div>
{banner}
<div class="hero" id="summary"><div class="ring" role="img" aria-label="Score {score} out of 100"><div><b>{score}</b><small>out of 100</small></div></div>
<div><div class="grade">{grade}</div>
<div class="kpis">{kpis}</div>
<div class="chips">{severity_chips}</div><div class="chips">{state_chips}</div>
<p class="lead">The score only uses what was verified; the coverage says how much could be verified. What does not apply to the free edition, what depends on the deployment and what this version does not check counts in neither.</p>{caps}</div></div>

<h2 id="domains">Score by domain</h2><div class="doms">{domains}</div>
<h2 id="actions">Priority actions</h2><div class="box"><ul>{actions}</ul></div>
{issues}
{comparison}
<h2 id="access">Who can use each model</h2><section>{access}</section>
<h2 id="controls">Controls by domain</h2>{sections}
{scope}
{notes}
<h2 id="enterprise">Enterprise features that do not apply</h2><div class="box"><p class="muted" style="margin:0 0 10px">They do not count in the score. Each one names the alternative audited in the free edition; they help decide on Enterprise.</p><ul>{enterprise}</ul></div>
<h2 id="inventory">Inventory</h2><div class="box inv">{inventory}</div>
<footer><span>{tool} · read-only, API only · {catalog}</span><span>{when}</span></footer>
</div></body></html>"""
