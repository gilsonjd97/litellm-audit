"""Self-contained HTML report: one UTF-8 file, no JavaScript and no external resources.

The composition is a monitor surface: the score, the findings and the coverage are read
before anything else, then the details. The light/dark switch is pure CSS (a radio group and
:has on the root), so the file keeps working offline with no script, and the palette is
generated from one dict per theme so the system default and both explicit choices cannot
drift apart. tests/test_report.py checks every text/background pair for WCAG AA in both
themes, so a new colour must be measured before it is used.
"""

import datetime as dt
import html

from . import __version__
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

# One sentence under each heading: what the section answers, so a reader who lands in the
# middle knows what is in front of them without reading the README.
DESC = {
    "domains": "Each domain scores 100 minus the points of its failures, weighted by domain; the total is the "
               "weighted mean of the domains with something verified. A dash means nothing in that domain could "
               "be checked in this run, which lowers the coverage instead of lowering the score.",
    "actions": "Critical and high failures, in the order they should be addressed. Each one says what was found "
               "and what closes it at the API level; the full evidence is under Controls by domain.",
    "issues": "What could not be read completely from the API. The controls that depend on it are «Not verified» "
              "and lower the coverage: an incomplete inventory is never reported as an empty one.",
    "changes": "What moved since the earlier audit, split by kind. Controls that depend on the vantage point are "
               "never counted as fixed or new when the origin changed.",
    "access": "Who reaches each model, computed from the key, team and user lists read in this run.",
    "controls": "Every control of the catalog, domain by domain, with the result and the evidence behind it. "
                "Failures come first; the controls that passed or could not be verified follow.",
    "scope": "Controls of the catalog that need a source this version does not query. They are not failures and "
             "they are not silently dropped: they were out of the audit's reach.",
    "notes": "Information about how the data was read and about the configuration. Nothing here lowers the score.",
    "enterprise": "Features that are not part of the free edition. They do not count in the score; each one names "
                  "the alternative that was audited instead.",
    "inventory": "What the API reported when the audit ran. Counts are read, not inferred.",
    "about": "The scoring rules, what every state means, and exactly what this run read and with which options.",
}

# Palette. Every value is a 6-digit hex (the contrast test reads them with a regex) and every
# text/background pair in the stylesheet must reach 4.5:1 in both themes.
LIGHT = {
    "bg": "#f5f7fa", "bg2": "#eceff5", "card": "#ffffff", "ink": "#0f172a", "muted": "#55617a",
    "line": "#e2e7f0", "track": "#e4e9f2", "soft": "#e8f4f7",
    "accent": "#0e7490", "accent2": "#155e75",
    "ok": "#0b7a45", "warn": "#92400e", "bad": "#b3261e",
    "c1": "#9f1239", "c1b": "#ffe4e6", "c2": "#9a3412", "c2b": "#ffedd5", "c3": "#854d0e", "c3b": "#fef9c3",
    "c4": "#1e40af", "c4b": "#dbeafe", "c5": "#475467", "c5b": "#f1f3f7", "okb": "#dcfce7",
    "b1": "#c02626", "b2": "#ea580c", "b3": "#ca8a04", "b4": "#2563eb",
}
DARK = {
    "bg": "#0a0d13", "bg2": "#141922", "card": "#10151d", "ink": "#e8edf6", "muted": "#9aa6ba",
    "line": "#1f2735", "track": "#1c2331", "soft": "#12242b",
    "accent": "#67e8f9", "accent2": "#a5f3fc",
    "ok": "#4ade80", "warn": "#fbbf24", "bad": "#fda4af",
    "c1": "#fda4af", "c1b": "#3a1220", "c2": "#fdba74", "c2b": "#3a1d0c", "c3": "#fde047", "c3b": "#33290d",
    "c4": "#93c5fd", "c4b": "#12233f", "c5": "#cbd5e1", "c5b": "#1b212c", "okb": "#0c2d1c",
    "b1": "#fb7185", "b2": "#fb923c", "b3": "#facc15", "b4": "#60a5fa",
}
# Printed on paper whatever theme is selected in the browser.
PRINT = dict(LIGHT, bg="#ffffff", card="#ffffff", bg2="#f4f5f7", ink="#111111", muted="#444444",
             line="#cfd4dd", track="#e6e8ee")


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
        evidence = "<details><summary>Evidence · %s</summary><ul class='ev'>%s</ul></details>" % (
            plural(len(r["evidence"]), "item", "items"),
            "".join("<li><code>%s</code></li>" % e(x) for x in r["evidence"]))
    return ("<article class='f sv-%s'><div class='fh'>%s<span class='cid'>%s</span></div><h4>%s</h4>"
            "<p>%s</p><p class='why'>%s</p><p class='do'><b>What to do (%s)</b> %s</p>%s</article>") % (
        r["severity"], state_chip(r), e(r["id"]), e(r.get("finding_title") or r["title"]), e(r["detail"]),
        e(r["why"]), e(SEVERITY_ACTION.get(r["severity"], "")), e(r["recommendation"]), evidence)


def access_table(ctx, cfg):
    if not ctx.models or ctx.keys is None or ctx.teams is None:
        return "<p class='empty'>Cannot be computed: models, keys or teams are missing.</p>"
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
        rows.append("<tr><td><code>%s</code><div class='sub'>%s</div></td><td>%s</td><td>%s</td>"
                    "<td class='num'>%d</td><td class='num'>%d</td><td class='num %s'>%d</td></tr>" % (
                        e(name), e(m.get("underlying")), e(TYPE_LABELS.get(kind or "", kind or "—")), " ".join(marks),
                        len(ctx.teams_with_access(name)), len(exp["explicit"]), "warn" if exp["wildcard"] else "",
                        len(exp["wildcard"])))
    return ("<div class='tw'><table><thead><tr><th>Alias / model</th><th>Type</th><th>Marks</th>"
            "<th class='num'>Teams</th><th class='num'>Explicit keys</th><th class='num'>Wildcard keys</th>"
            "</tr></thead><tbody>%s</tbody></table></div><p class='foot'>«Wildcard» means the key reaches the "
            "model because it or its team has access to every model, not because it was granted. Computed with "
            "LiteLLM's documented rules (intersection of key and team; empty list = all models). Marks come from "
            "the API only: local or external from api_base; experimental or without guardrails from model_info "
            "fields or words in the name; context from max_input_tokens.</p>") % "".join(rows)


def _comparison_body(c):
    def rows(pairs):
        return "".join("<li>%s <span class='cid'>%s</span> <strong>%s</strong> "
                       "<span class='muted'>was %s</span></li>" % (
                           state_chip(r), e(r["id"]), e(r["title"]),
                           e(STATE_LABELS.get(before, before).lower())) for r, before in pairs) or \
            "<li class='muted'>None</li>"
    always = ("new_failures", "fixed")
    blocks = "".join("<h4>%s</h4><ul class='plain'>%s</ul>" % (e(COMPARISON_TITLES[g]), rows(c[g]))
                     for g in COMPARISON_GROUPS if g in always or c[g])
    notices = "".join("<p class='cap'>%s</p>" % e(n) for n in c.get("notices") or [])
    return ("<div class='card'>%s<p class='sub'>Earlier audit: %s · score %s · coverage %s %%</p>%s</div>" % (
        notices, e(c["previous_date"]), e("no grade" if c["previous_score"] is None else c["previous_score"]),
        e(c["previous_coverage"]), blocks))


def _state_legend():
    items = [
        ("Pass", "var(--ok)", "Verified through the API and compliant."),
        ("Fail", "var(--b1)", "Verified and not compliant. Subtracts points by severity."),
        ("Accepted risk", "var(--b4)", "Fails, but an active exception covers it. Does not subtract."),
        ("Not verified", "var(--warn)", "The tool tried and could not conclude. Lowers the coverage."),
        ("Not covered", "var(--muted)", "Needs a source this version does not query, or a later phase."),
        ("Not applicable", "var(--muted)", "An Enterprise feature, or another context that does not apply."),
        ("Out of scope", "var(--muted)", "Depends on the deployment, not on the proxy."),
    ]
    return "".join("<li><span class='dot' style='background:%s'></span><b>%s</b> %s</li>" % (c, e(t), e(d))
                   for t, c, d in items)


def _vars(palette):
    return "".join("--%s:%s;" % (k, v) for k, v in palette.items())


BASE_CSS = """
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.62 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
[id]{scroll-margin-top:88px}
a{color:var(--accent);text-underline-offset:2px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;background:var(--bg2);color:var(--ink);padding:1px 5px;border-radius:5px;overflow-wrap:anywhere}
::selection{background:var(--soft)}
.skip{position:absolute;left:10px;top:-44px;z-index:70;background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:8px 12px;text-decoration:none;font-size:13px;transition:top .15s}
.skip:focus{top:10px}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}

/* ---- top bar and theme switch ---------------------------------------- */
.top{position:sticky;top:0;z-index:50;display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:8px 20px;background:var(--card);border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:9px;font-weight:700;font-size:14px;letter-spacing:-.012em;white-space:nowrap}
.mark{width:18px;height:18px;border-radius:6px;background:var(--accent);box-shadow:inset 0 0 0 4px var(--soft)}
.tag{font-size:10px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;background:var(--bg2);color:var(--muted);padding:3px 7px;border-radius:5px;white-space:nowrap}
.topmeta{margin-left:auto;display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.pill{background:var(--bg2);color:var(--muted);border-radius:6px;padding:3px 8px;font-size:11.5px;white-space:nowrap}
.pill b{color:var(--ink);font-weight:650}
.seg{display:flex;gap:2px;padding:2px;border:1px solid var(--line);border-radius:9px;background:var(--bg2)}
.seg input{position:absolute;width:1px;height:1px;margin:0;opacity:0;pointer-events:none}
.seg label{font-size:11.5px;font-weight:650;padding:4px 9px;border-radius:7px;color:var(--muted);cursor:pointer;user-select:none;transition:color .15s,background .15s}
.seg label:hover{color:var(--ink)}
.seg input:checked+label{background:var(--card);color:var(--ink);box-shadow:0 1px 2px rgba(8,12,20,.10)}
.seg input:focus-visible+label{outline:2px solid var(--accent);outline-offset:2px}

/* ---- shell ----------------------------------------------------------- */
.layout{display:grid;grid-template-columns:226px minmax(0,1fr);gap:34px;max-width:1220px;margin:0 auto;padding:26px 20px 56px;align-items:start}
.side{position:sticky;top:74px;min-width:0}
.side-h{font:700 10.5px/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.13em;text-transform:uppercase;color:var(--muted);margin:0 0 9px;padding-left:11px}
.toc{display:flex;flex-direction:column;gap:1px}
.toc a{display:grid;grid-template-columns:20px 1fr;gap:8px;align-items:baseline;padding:6px 10px;border-radius:8px;color:var(--muted);text-decoration:none;line-height:1.35;border-left:2px solid transparent}
.toc a:hover{background:var(--bg2);color:var(--ink)}
.toc .n{font:600 10.5px/1 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);opacity:.8}
.toc a:hover .n{color:var(--accent)}
.side-note{margin:20px 0 0;padding:12px 13px;border-radius:10px;background:var(--card);border:1px solid var(--line);color:var(--muted);font-size:11.5px;line-height:1.55}
.side-note b{color:var(--ink);font-weight:650;display:block;margin-bottom:3px}

/* ---- headings -------------------------------------------------------- */
main{min-width:0}
h1{font-size:clamp(22px,2.3vw,28px);line-height:1.18;letter-spacing:-.026em;margin:0;font-weight:720}
.deck{color:var(--muted);font-size:14px;margin:6px 0 0;max-width:70ch}
.meta{display:flex;flex-wrap:wrap;gap:5px 16px;align-items:center;font-size:12.5px;color:var(--muted);margin:10px 0 0}
.meta b{color:var(--ink);font-weight:600}
.meta code{background:var(--bg2)}
h2{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap;font-size:18px;letter-spacing:-.016em;margin:0 0 5px;font-weight:700}
.kick{font:700 10.5px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.12em;color:var(--muted);text-transform:uppercase}
.sec{margin:30px 0 0}
.desc{color:var(--muted);font-size:13.5px;margin:0 0 14px;max-width:88ch}
.desc.small,.small{font-size:12px}
.foot{color:var(--muted);font-size:11.5px;margin:10px 0 0;max-width:92ch;line-height:1.5}
h3{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;font-size:15.5px;margin:0 0 4px;font-weight:680;letter-spacing:-.012em}
h4{margin:14px 0 4px;font-size:13px;font-weight:700;letter-spacing:.01em}
.muted{color:var(--muted)}
.sub{color:var(--muted);font-size:11.5px;line-height:1.4}

/* ---- hero ------------------------------------------------------------ */
.hero{display:grid;grid-template-columns:186px minmax(0,1fr);gap:26px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:22px 24px;margin:18px 0 0}
.ring{width:158px;height:158px;border-radius:50%;background:conic-gradient(var(--ring) calc(var(--deg,0)*1deg),var(--track) 0);display:grid;place-items:center;position:relative;margin:0 auto}
.ring::after{content:"";position:absolute;inset:11px;border-radius:50%;background:var(--card)}
.ring>div{position:relative;z-index:1;text-align:center}
.ring b{display:block;font-size:43px;line-height:1;letter-spacing:-.045em;font-weight:750;color:var(--ink)}
.ring small{display:block;margin-top:5px;font-size:9.5px;letter-spacing:.11em;text-transform:uppercase;color:var(--muted)}
.grade{font-size:13px;font-weight:600;margin:0;color:var(--ink)}
.grade b{color:var(--accent2)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(126px,1fr));gap:8px;margin:13px 0 0}
.kpi{background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:9px 11px}
.kpi b{display:block;font-size:19px;line-height:1.3;letter-spacing:-.02em}
.kl{display:block;font:700 9.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);margin-bottom:2px}
.ks{display:block;font-size:11px;color:var(--muted);margin-top:1px}
.chips{display:flex;flex-wrap:wrap;gap:5px;margin:11px 0 0;align-items:center}
.chip{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:650;white-space:nowrap;letter-spacing:.01em}
.s-critical{background:var(--c1b);color:var(--c1)}
.s-high{background:var(--c2b);color:var(--c2)}
.s-medium{background:var(--c3b);color:var(--c3)}
.s-low{background:var(--c4b);color:var(--c4)}
.s-info{background:var(--c5b);color:var(--c5)}
.e-pass{background:var(--okb);color:var(--ok)}
.e-not_verified{background:var(--c3b);color:var(--warn)}
.e-not_covered,.e-not_applicable,.e-out_of_scope{background:var(--c5b);color:var(--muted)}
.e-accepted{background:var(--c4b);color:var(--c4)}
.dist{display:flex;height:7px;border-radius:99px;overflow:hidden;background:var(--track);margin:11px 0 6px}
.dist span{display:block;height:100%}
.cap{color:var(--c1);font-size:13px;font-weight:600;margin:11px 0 0;padding:9px 12px;background:var(--c1b);border-radius:10px}
.banner{color:var(--c2);font-size:13px;font-weight:600;margin:14px 0 0;padding:10px 13px;background:var(--c2b);border-radius:10px}
.banner code{background:var(--card);color:var(--ink)}
.lead{font-size:12.5px;color:var(--muted);margin:12px 0 0;max-width:70ch}

/* ---- cards, lists, tables -------------------------------------------- */
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:17px 19px}
.plain{list-style:none;margin:0;padding:0}
.plain>li{padding:7px 0;border-bottom:1px solid var(--line);font-size:13.5px}
.plain>li:last-child{border-bottom:0;padding-bottom:0}
.plain>li b{font-weight:650}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px;vertical-align:1px}
.doms{display:grid;grid-template-columns:repeat(auto-fill,minmax(204px,1fr));gap:10px}
.dom{display:block;text-decoration:none;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:13px 14px;transition:border-color .16s,transform .16s,box-shadow .16s}
.dom:hover,.dom:focus-visible{border-color:var(--accent);transform:translateY(-1px);box-shadow:0 8px 20px -14px rgba(8,12,20,.45);outline:none}
.dtop{display:flex;align-items:baseline;justify-content:space-between;gap:8px}
.dn{font-size:11.5px;font-weight:650;color:var(--muted);line-height:1.35}
.dn b{display:block;font-size:12.5px;color:var(--ink);font-weight:650;letter-spacing:-.005em}
.ds{font-size:25px;font-weight:750;letter-spacing:-.035em;line-height:1}
.bar{height:4px;border-radius:99px;background:var(--track);margin:9px 0 7px;overflow:hidden}
.bar span{display:block;height:100%;border-radius:99px}
.dm{font-size:11px;color:var(--muted)}
ol.acts{list-style:none;margin:0;padding:0;counter-reset:a}
ol.acts>li{position:relative;padding:12px 0 12px 36px;border-bottom:1px solid var(--line)}
ol.acts>li:last-child{border-bottom:0;padding-bottom:0}
ol.acts>li::before{counter-increment:a;content:counter(a,decimal-leading-zero);position:absolute;left:0;top:13px;width:24px;height:22px;border-radius:6px;background:var(--bg2);color:var(--muted);font:700 10px/22px ui-monospace,SFMono-Regular,Menlo,monospace;text-align:center}
.ah{display:flex;gap:8px;align-items:center;flex-wrap:wrap;font-size:13.5px}
.ah strong{font-weight:650}
.when{font-size:11px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.acts p{margin:5px 0 0;font-size:13px}
.f{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--line);border-radius:12px;padding:13px 16px;margin:0 0 9px}
.f .fh{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px}
.f h4{margin:0;font-size:14.5px;font-weight:680;letter-spacing:-.012em}
.f p{margin:6px 0 0;font-size:13px}
.f .why{color:var(--muted)}
.do{margin-top:10px!important;padding:9px 12px;border-radius:9px;background:var(--soft);color:var(--ink);font-size:12.5px}
.do b{font-weight:700}
.sv-critical{border-left-color:var(--b1)}
.sv-high{border-left-color:var(--b2)}
.sv-medium{border-left-color:var(--b3)}
.sv-low{border-left-color:var(--b4)}
.cid{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:var(--muted);background:var(--bg2);padding:1px 6px;border-radius:5px;white-space:nowrap}
.cid.wrap{white-space:normal;overflow-wrap:anywhere;line-height:1.7}
details{margin-top:9px}
summary{cursor:pointer;font-size:11.5px;font-weight:650;color:var(--accent);list-style:none}
summary::-webkit-details-marker{display:none}
summary::before{content:"+ ";font-family:ui-monospace,Menlo,monospace}
details[open] summary::before{content:"− "}
.ev{margin:7px 0 0;padding:0;list-style:none;display:flex;flex-direction:column;gap:3px}
.ev li{font-size:12px}
.ev code{display:inline-block;word-break:break-word}
.tw{overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--card)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
thead th{position:sticky;top:0;z-index:1;background:var(--bg2);color:var(--muted);font:700 9.5px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.1em;text-transform:uppercase;white-space:nowrap}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:var(--bg)}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.warn{color:var(--bad);font-weight:700}
table.ctl td:first-child{width:132px}
table.ctl td{font-size:12.5px}
table.ctl td .sub{font-size:11px}
.domblock{margin:0 0 18px}
.domblock:last-child{margin-bottom:0}
.domhead{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap;margin-bottom:2px}
.domhead .bar{flex:1;min-width:90px;margin:0}
.domhead .ds{font-size:17px;letter-spacing:-.02em}
.iv{display:flex;justify-content:space-between;gap:14px;align-items:baseline;padding:8px 0;border-bottom:1px solid var(--line)}
.iv:last-child{border-bottom:0}
.iv span{color:var(--muted);font-size:12.5px}
.iv strong{font-weight:650;text-align:right;font-size:12.5px}
.inv{display:grid;grid-template-columns:repeat(auto-fit,minmax(258px,1fr));gap:0 30px}
.legend{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:18px 30px}
.legend h3{font-size:13px;margin:0 0 6px}
.legend p,.legend li{font-size:12.5px;color:var(--muted);margin:0}
.legend .plain>li{padding:5px 0}
.empty{color:var(--muted);font-size:13px;margin:0}
footer{max-width:1220px;margin:0 auto;padding:14px 20px 40px;border-top:1px solid var(--line);color:var(--muted);font-size:11.5px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}

@media (max-width:900px){
  .layout{grid-template-columns:minmax(0,1fr);gap:16px;padding-top:16px}
  .side{position:static}
  .toc{flex-direction:row;overflow-x:auto;max-width:100%;gap:4px;padding-bottom:2px;scrollbar-width:none}
  .toc::-webkit-scrollbar{display:none}
  .toc a{grid-template-columns:auto 1fr;white-space:nowrap;border-left:0;border-bottom:2px solid transparent;padding:6px 10px}
  .toc .n{display:none}
  .side-h,.side-note{display:none}
  .hero{grid-template-columns:1fr;gap:18px;justify-items:center;text-align:center}
  .chips,.kpis{justify-content:center}
  .lead{margin-inline:auto}
}
@media (max-width:560px){
  .topmeta{order:3;width:100%}
  .hero{padding:18px}
  .card{padding:14px}
  .seg{margin-left:auto}
}
@media (prefers-reduced-motion:reduce){
  *{transition:none!important;animation:none!important;scroll-behavior:auto!important}
}
"""

PRINT_CSS = """
.top,.side,.skip{display:none}
.layout{display:block;max-width:none;padding:0}
body{font-size:10.5pt}
.sec{margin-top:16pt}
.card,.f,.dom,.hero,.tw{box-shadow:none;border-color:#cfd4dd;break-inside:avoid}
h2,h3{break-after:avoid}
a{color:inherit;text-decoration:none}
footer{max-width:none}
@page{margin:14mm}
"""


def _style():
    light, dark, printed = _vars(LIGHT), _vars(DARK), _vars(PRINT)
    return "\n".join([
        ":root{" + light + "color-scheme:light dark}",
        "@media (prefers-color-scheme:dark){:root{" + dark + "}}",
        ":root:has(#th-light:checked){" + light + "color-scheme:light}",
        ":root:has(#th-dark:checked){" + dark + "color-scheme:dark}",
        BASE_CSS,
        "@media print{:root{" + printed + "}",
        ":root:has(#th-light:checked),:root:has(#th-dark:checked){" + printed + "}",
        PRINT_CSS + "}",
    ])


def render(catalog, results, sc, ctx, cfg, ev, comparison=None, notices=None):
    meta = ev.get("meta") or {}
    run = meta.get("run") or {}
    flags = run.get("flags") or {}
    when = moment(ev).strftime("%Y-%m-%d %H:%M") + " UTC"
    tool = str(meta.get("tool", "litellm-audit")).split(" ")[0]
    value = sc["score"]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    failures = sorted([r for r in results if r["state"] == "fail"],
                      key=lambda r: (order.get(r["severity"], 9), r["id"]))
    priority = [r for r in failures if r["severity"] in ("critical", "high")]

    # ---- score by domain ------------------------------------------------
    domain_cards, domain_blocks = [], []
    for d in catalog["domains"]:
        dd = sc["domains"][d["id"]]
        n = dd["score"]
        coverage = "%d of %d verified" % (dd["verified"], dd["applicable"]) if dd["applicable"] else "nothing to verify"
        if dd.get("provisional"):
            coverage += " · provisional"
        domain_cards.append(
            "<a class='dom' href='#%s'><div class='dtop'><span class='dn'><b>%s</b>%s</span>"
            "<span class='ds' style='color:%s'>%s</span></div>"
            "<div class='bar'><span style='width:%s%%;background:%s'></span></div>"
            "<div class='dm'>%s · %s</div></a>" % (
                e(d["id"]), e(d["id"]), e(d["name"]), color(n), "—" if n is None else n, n or 0, color(n),
                e(coverage), plural(dd["failures"], "failure", "failures")))

        mine = [r for r in results if r["domain"] == d["id"]]
        failed = [r for r in mine if r["state"] == "fail"]
        rest = [r for r in mine if r["state"] != "fail"]
        rows = "".join(
            "<tr><td>%s</td><td><span class='cid'>%s</span></td><td>%s<div class='sub'>%s</div></td>"
            "<td class='sub'>%s</td></tr>" % (
                state_chip(r), e(r["id"]), e(r["title"]), e(r["detail"]),
                e(SOURCE_LABELS.get(r["source"], r["source"]))) for r in rest)
        others = ("<details><summary>%s in this domain</summary><div class='tw'><table class='ctl'>"
                  "<tbody>%s</tbody></table></div></details>" % (
                      plural(len(rest), "other control", "other controls"), rows)) if rows else ""
        domain_blocks.append(
            "<div class='domblock' id='%s'><div class='domhead'><h3>%s <span class='sub'>%s</span></h3>"
            "<span class='bar'><span style='width:%s%%;background:%s'></span></span>"
            "<span class='ds' style='color:%s'>%s</span></div>%s%s</div>" % (
                e(d["id"]), e(d["name"]), e(coverage), n or 0, color(n), color(n),
                "—" if n is None else "%s/100" % n,
                "".join(failure_card(r) for r in failed),
                others if rest else ""))

    # ---- priority actions ----------------------------------------------
    actions = "".join(
        "<li><div class='ah'>%s<span class='cid'>%s</span><strong>%s</strong>"
        "<span class='when'>%s</span></div><p>%s</p><p class='do'><b>Do:</b> %s</p></li>" % (
            state_chip(r), e(r["id"]), e(r.get("finding_title") or r["title"]),
            e(SEVERITY_ACTION.get(r["severity"], "")), e(r["detail"]), e(r["recommendation"]))
        for r in priority) or "<li class='empty'>No critical or high failures.</li>"

    # ---- collection issues, notes, scope --------------------------------
    issues = ""
    if ev.get("errors"):
        issues = "<div class='card'><ul class='plain'>%s</ul></div>" % "".join(
            "<li><b>%s</b> %s</li>" % (e(k), e(v)) for k, v in sorted(ev["errors"].items()))
    items = ["<li><b>%s</b> %s</li>" % (e(k), e(v)) for k, v in sorted((ev.get("notices") or {}).items())]
    items += ["<li>%s</li>" % e(n) for n in notices or []]
    notes = "<div class='card'><ul class='plain'>%s</ul></div>" % "".join(items) if items else ""

    uncovered = [r for r in results if r["state"] == "not_covered"]
    scope = ""
    if uncovered:
        groups = {}
        for r in uncovered:
            groups.setdefault(r["source"], []).append(r["id"])
        scope = "<div class='card'><p class='sub'>%d of the %d catalog controls. They count neither in the score " \
                "nor in the coverage, and they do not mean the installation fails them: it means they were not " \
                "looked at here.</p><ul class='plain'>%s</ul></div>" % (
                    len(uncovered), len(results), "".join(
                        "<li><b>%s</b> · %s <span class='cid wrap'>%s</span></li>" % (
                            e(SOURCE_LABELS.get(s, s)), plural(len(ids), "control", "controls"), e(", ".join(ids)))
                        for s, ids in sorted(groups.items(), key=lambda x: (-len(x[1]), x[0]))))

    enterprise = "".join("<li><b>%s</b> <span class='cid'>%s</span> %s</li>" % (
        e(r["title"]), e(r["id"]), e(r["detail"])) for r in results if r.get("enterprise")) or \
        "<li class='muted'>None</li>"

    # ---- inventory and run details --------------------------------------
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
    inventory_html = "".join("<div class='iv'><span>%s</span><strong>%s</strong></div>" % (e(a), e(b))
                             for a, b in inventory)

    catalog_info = run.get("catalog") or {}
    config_info = run.get("config") or {}
    def sha(x):
        return (str(x)[:12] + "…") if x else "—"
    options = ", ".join("%s=%s" % (k, flags[k]) for k in ("timeout", "retries", "max_items", "max_key_info")
                        if flags.get(k) is not None) or "defaults"
    technical = [("Tool", run.get("tool_version") or __version__),
                 ("Python", run.get("python") or "—"),
                 ("Origin", meta.get("origin") or "not stated"),
                 ("Catalog", "%s · sha256 %s" % (catalog_info.get("version") or catalog.get("version"),
                                                 sha(catalog_info.get("sha256")))),
                 ("Configuration", "sha256 %s" % sha(config_info.get("sha256"))),
                 ("Options", options)]
    technical_html = "".join("<div class='iv'><span>%s</span><strong>%s</strong></div>" % (e(a), e(b))
                             for a, b in technical)

    # ---- hero ------------------------------------------------------------
    caps = ""
    if sc.get("cap"):
        caps += "<p class='cap'>%s</p>" % e(sc["cap"]["message"])
    if sc.get("provisional"):
        caps += ("<p class='cap'>Provisional score: domains with no verified control: %s.</p>"
                 % e(", ".join(sc["unverified_domains"])))
    sev, states = sc["severities"], sc["states"]
    findings = sum(sev[s] for s in SEVERITIES if s != "info")
    order_domain = [s for s in ("critical", "high", "medium", "low") if sev[s]]
    dist = ""
    if order_domain:
        total = sum(sev[s] for s in order_domain)
        dist = "<div class='dist' role='img' aria-label='Findings by severity'>%s</div><p class='sub' " \
               "style='margin:0'>%s</p>" % (
                   "".join("<span style='width:%.1f%%;background:var(--b%s)'></span>" % (
                       100.0 * sev[s] / total, {"critical": "1", "high": "2", "medium": "3", "low": "4"}[s])
                       for s in order_domain),
                   " · ".join("<b>%d</b> %s" % (sev[s], s) for s in order_domain))
    kpis = [("Verified", "%d of %d" % (sc["verified"], sc["applicable"]), "coverage %s %%" % sc["coverage"]),
            ("Findings", str(findings), "%d critical · %d high" % (sev["critical"], sev["high"])
             if sev["critical"] + sev["high"] else "none critical or high"),
            ("Not verified", str(states["not_verified"]), "need another pass"),
            ("Not evaluated", str(states["not_covered"] + states["out_of_scope"]),
             "%d not covered · %d out of scope" % (states["not_covered"], states["out_of_scope"]))]
    kpis_html = "".join("<div class='kpi'><span class='kl'>%s</span><b>%s</b><span class='ks'>%s</span></div>" % (
        e(a), e(b), e(c)) for a, b, c in kpis)
    state_chips = "".join("<span class='chip e-%s'>%d %s</span>" % (k, states[k], STATE_COUNT[k])
                          for k in ("pass", "not_verified", "not_covered", "not_applicable", "out_of_scope",
                                    "accepted") if states[k])
    grade = ("No grade · coverage %s %%" % sc["coverage"]) if value is None else (
        "Grade <b>%s</b> · coverage %s %%" % (e(sc["grade"]), sc["coverage"]))
    ring = "—" if value is None else value
    ring_deg = 0 if value is None else value * 3.6
    ring_color = "var(--track)" if value is None else color(value)
    aria = "No score" if value is None else "Score %s out of 100" % value

    banner = ""
    if flags.get("insecure"):
        banner += ("<p class='banner'>Run with <code>--insecure</code>: the proxy certificate was not verified, "
                   "so nothing guarantees the answers came from the audited proxy. D2.07 stays not verified.</p>")
    if flags.get("pseudonymize"):
        banner += "<p class='foot'>E-mail addresses were replaced by stable pseudonyms (anon-…).</p>"

    # ---- sections, in document order -------------------------------------
    blocks = [("domains", "Score by domain", "<div class='doms'>%s</div>" % "".join(domain_cards))]
    blocks.append(("actions", "Priority actions",
                   "<div class='card'><ol class='acts'>%s</ol></div>" % actions))
    if issues:
        blocks.append(("issues", "Collection issues", issues))
    if comparison:
        blocks.append(("changes", "Changes since the earlier audit", _comparison_body(comparison)))
    blocks.append(("access", "Who can use each model", access_table(ctx, cfg)))
    blocks.append(("controls", "Controls by domain", "".join(domain_blocks)))
    if scope:
        blocks.append(("scope", "What this version does not cover", scope))
    if notes:
        blocks.append(("notes", "Notes", notes))
    blocks.append(("enterprise", "Enterprise features that do not apply",
                   "<div class='card'><ul class='plain'>%s</ul></div>" % enterprise))
    blocks.append(("inventory", "Inventory", "<div class='card inv'>%s</div>" % inventory_html))
    sc_rules = catalog.get("scoring") or {}
    blocks.append(("about", "How to read this report", (
        "<div class='card'><div class='legend'>"
        "<div><h3>Score</h3><p>A domain scores 100 minus the points of its failures, capped per severity. The "
        "total is the weighted mean of the domains with something verified. A critical failure caps it at %d; "
        "coverage below %d %% caps it at %d; coverage below %d %% gives no grade at all.</p>"
        "<h3 style='margin-top:14px'>Coverage</h3><p>The share of applicable controls the API could actually "
        "verify. A high score over low coverage is not a good result: it means little was checked.</p></div>"
        "<div><h3>States</h3><ul class='plain'>%s</ul></div>"
        "<div><h3>This run</h3>%s</div></div></div>") % (
            round(sc_rules.get("max_score_with_critical", 49)),
            round(sc_rules.get("min_coverage_above_c", 50)),
            round(sc_rules.get("max_score_low_coverage", 74)),
            round(sc_rules.get("min_coverage_for_grade", 25)),
            _state_legend(), technical_html)))

    nav, sections = ["<a href='#summary'><span class='n' aria-hidden='true'>·</span><span>Summary</span></a>"], []
    for i, (anchor, title, body) in enumerate(blocks, 1):
        desc = DESC.get(anchor, "")
        nav.append("<a href='#%s'><span class='n' aria-hidden='true'>%02d</span><span>%s</span></a>"
                   % (anchor, i, e(title)))
        sections.append("<section class='sec'><h2 id='%s'><span class='kick' aria-hidden='true'>%02d</span>"
                        "<span>%s</span></h2><p class='desc'>%s</p>%s</section>" % (
                            anchor, i, e(title), e(desc), body))

    return TEMPLATE.format(
        style=_style(), url=e(meta.get("url")), when=e(when), tool=e(tool),
        origin=e(meta.get("origin") or "not stated"), version=e(ver or "not detected"),
        ring=ring, ring_deg=ring_deg, ring_color=ring_color, aria=aria, grade=grade,
        kpis=kpis_html, dist=dist, state_chips=state_chips, caps=caps, nav="".join(nav),
        banner=banner, sections="".join(sections))


TEMPLATE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>LiteLLM audit report</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='9' fill='%230e7490'/%3E%3Ccircle cx='16' cy='16' r='5' fill='%23ffffff'/%3E%3C/svg%3E">
<style>{style}</style></head><body>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <div class="brand"><span class="mark" aria-hidden="true"></span>LiteLLM audit <span class="tag">{tool}</span></div>
  <div class="topmeta"><span class="pill">LiteLLM <b>{version}</b></span><span class="pill">{when}</span></div>
  <div class="seg" role="radiogroup" aria-label="Colour theme">
    <input type="radio" name="theme" id="th-auto" checked><label for="th-auto" title="Follow the system setting">Auto</label><input type="radio" name="theme" id="th-light"><label for="th-light">Light</label><input type="radio" name="theme" id="th-dark"><label for="th-dark">Dark</label>
  </div>
</header>
<div class="layout">
<aside class="side">
  <p class="side-h">Contents</p>
  <nav class="toc" aria-label="Sections">{nav}</nav>
  <div class="side-note"><b>Read-only audit</b>Every request was a GET without a body. Nothing in the proxy was
  changed by this run.</div>
</aside>
<main id="main">
  <h1>Security and governance of the LLM proxy</h1>
  <p class="deck">What a proxy administrator key can see of the proxy, scored control by control, with the evidence
  behind every result.</p>
  <div class="meta"><span>Instance <b><code>{url}</code></b></span><span>LiteLLM <b>{version}</b></span>
  <span>{when}</span><span>Origin <b>{origin}</b></span></div>
  {banner}
  <section class="hero" id="summary">
    <div class="ring" style="--deg:{ring_deg};--ring:{ring_color}" role="img" aria-label="{aria}">
      <div><b>{ring}</b><small>out of 100</small></div>
    </div>
    <div>
      <p class="grade">{grade}</p>
      <div class="kpis">{kpis}</div>
      {dist}
      <div class="chips">{state_chips}</div>
      <p class="lead">The score only uses what was verified; the coverage says how much could be verified. What does
      not apply to the free edition, what depends on the deployment and what this version does not check counts in
      neither.</p>
      {caps}
    </div>
  </section>
  {sections}
</main>
</div>
<footer><span>{tool} · read-only, API only</span><span>Instances of the same catalog can be compared with
<code>--compare</code></span></footer>
</body></html>"""
