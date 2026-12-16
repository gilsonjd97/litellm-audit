"""HTML report: structure, escaping, wording and color contrast in both themes."""

import re
import unittest
from html.parser import HTMLParser

from fixtures import CATALOG, NOW, config, evidence, key, probe
from litellm_audit import engine, report
from litellm_audit.controls import Context

VOID = {"meta", "br", "img", "input", "hr", "link"}


def render(ev=None, cfg=None, comparison=None, notices=None):
    ev = ev if ev is not None else evidence()
    cfg = cfg or config()
    results, ctx = engine.evaluate(CATALOG, ev, cfg, now=NOW)
    sc = engine.score(CATALOG, results)
    return report.render(CATALOG, results, sc, Context(ev, cfg, CATALOG, NOW), cfg, ev, comparison, notices)


def with_findings():
    ev = evidence()
    ev["anonymous"]["/docs"] = probe(200, True)
    key(ev, "app-chat-prod")["expires"] = None
    ev["errors"]["guardrails"] = "/guardrails/list: HTTP 500"
    ev["guardrails"] = None
    ev["notices"]["version"] = "The version was read from /openapi.json (info.version)."
    return ev


class Balance(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack, self.errors = [], []

    def handle_starttag(self, tag, attrs):
        if tag not in VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()
        else:
            self.errors.append(tag)


class Structure(unittest.TestCase):
    def test_well_formed_and_self_contained(self):
        for html in (render(), render(with_findings())):
            parser = Balance()
            parser.feed(html)
            self.assertEqual((parser.errors, parser.stack), ([], []))
            self.assertEqual(re.findall(r"\{[a-z_]+\}", html), [])
            ids = set(re.findall(r"""id=["']([^"']+)""", html))
            self.assertFalse(set(re.findall(r"""href=["']#([^"']+)""", html)) - ids)
            self.assertNotIn("<script", html.lower())
            self.assertEqual(re.findall(r"""(?:src|href)=["'](?:https?:)?//""", html), [])
            self.assertNotIn("None", re.sub(r"<style>.*?</style>", "", html, flags=re.S))

    def test_api_data_is_escaped(self):
        ev = evidence()
        ev["models"][0]["model_name"] = "<script>alert(1)</script>"
        html = render(ev)
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_four_indicators_and_origin(self):
        html = render()
        self.assertEqual(html.count("class='kpi'"), 4)
        self.assertIn("Origin <b>internal</b>", html)


class Wording(unittest.TestCase):
    def test_counts_read_well_for_one_and_many(self):
        ev = with_findings()
        cfg = config(exceptions={"D2.04": {"reason": "x", "owner": "y", "expires": "2099-01-01"}})
        html = render(ev, cfg)
        self.assertIn(">1 accepted<", html)
        self.assertIn("1 failure<", html)
        self.assertRegex(html, r">\d+ passed<")
        self.assertNotRegex(html, r"\b1 failures\b|\b0 critical<")

    def test_issues_and_notes_are_separate(self):
        html = render(with_findings(), notices=["Exception D3.07 expires on 2026-11-01 (owner: y): review it."])
        issues = html.split("id='issues'")[1].split("<h2")[0]
        notes = html.split("id='notes'")[1].split("<h2")[0]
        self.assertIn("guardrails", issues)
        self.assertNotIn("openapi", issues)
        self.assertIn("openapi", notes)
        self.assertIn("D3.07 expires", notes)
        self.assertIn("href='#issues'", html)

    def test_insecure_banner(self):
        ev = evidence()
        ev["meta"]["run"] = {"flags": {"insecure": True}}
        self.assertIn("class='banner'", render(ev))
        self.assertNotIn("class='banner'", render())

    def test_comparison_section(self):
        results, _ = engine.evaluate(CATALOG, evidence(), config(), now=NOW)
        previous = {"date": "2026-09-01", "origin": "internal", "score": {"score": 80, "coverage": 90},
                    "controls": [{"id": "D3.01", "state": "fail"}]}
        c = engine.compare(CATALOG, results, previous, {"origin": "internal"})
        html = render(comparison=c)
        self.assertIn("id='changes'", html)
        self.assertIn("href='#changes'", html)
        self.assertIn("D3.01", html.split("id='changes'")[1].split("<h2")[0])


def _luminance(color):
    c = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _variables(css):
    out = {}
    for name, value in re.findall(r"--([a-z0-9]+):#([0-9a-f]{6}|[0-9a-f]{3})\b", css):
        out[name] = "#" + (value if len(value) == 6 else "".join(ch * 2 for ch in value))
    return out


def contrast(a, b):
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class Contrast(unittest.TestCase):
    """WCAG AA (4.5:1) for every text color on the background it is drawn on, in both themes."""

    TEXT_ON_SURFACES = [(t, s) for t in ("ink", "muted", "accent", "ok", "warn", "bad") for s in ("bg", "card")] + [("ink", "bg2")]

    def themes(self):
        css = render().split("<style>")[1].split("</style>")[0]
        light_part, dark_part = css.split("@media (prefers-color-scheme:dark)")
        light = _variables(light_part)
        dark = dict(light, **_variables(dark_part.split("}}")[0]))
        return css, {"light": light, "dark": dark}

    def pairs(self, css):
        found = set(self.TEXT_ON_SURFACES)
        for body in re.findall(r"\{([^{}]*)\}", css):
            fg = re.search(r"(?:^|;)color:var\(--([a-z0-9]+)\)", body)
            bg = re.search(r"background:var\(--([a-z0-9]+)\)", body)
            if fg and bg:
                found.add((fg.group(1), bg.group(1)))
        return found

    def test_every_pair_reaches_aa(self):
        css, themes = self.themes()
        pairs = self.pairs(css)
        self.assertIn(("muted", "bg2"), pairs)
        for name, colors in themes.items():
            for fg, bg in sorted(pairs):
                with self.subTest(theme=name, pair=(fg, bg)):
                    self.assertGreaterEqual(contrast(colors[fg], colors[bg]), 4.5)

    def test_high_and_medium_look_different(self):
        _, themes = self.themes()
        for name, colors in themes.items():
            with self.subTest(theme=name):
                self.assertNotEqual(colors["c2b"], colors["c3b"])
                self.assertNotEqual(colors["b2"], colors["b3"])
                self.assertGreater(abs(_luminance(colors["b2"]) - _luminance(colors["b3"])), 0.05)


class Theme(unittest.TestCase):
    """The switch is CSS only: three radios, :has on the root, a white print override."""

    def setUp(self):
        self.html = render()
        self.css = self.html.split("<style>")[1].split("</style>")[0]

    def test_three_states_without_any_script(self):
        self.assertNotIn("<script", self.html.lower())
        self.assertEqual(re.findall(r'id="th-(auto|light|dark)"', self.html), ["auto", "light", "dark"])
        for state in ("auto", "light", "dark"):
            self.assertIn('for="th-%s"' % state, self.html)

    def test_each_radio_sits_right_before_its_label(self):
        # `input:checked + label` is the selected pill: adjacency is part of the mechanism.
        self.assertRegex(self.html, r'id="th-auto" checked><label for="th-auto"')
        self.assertRegex(self.html, r'id="th-light"><label for="th-light"')
        self.assertRegex(self.html, r'id="th-dark"><label for="th-dark"')

    def test_the_system_setting_is_the_default(self):
        self.assertIn("prefers-color-scheme:dark", self.css)
        self.assertIn(":root:has(#th-dark:checked)", self.css)
        self.assertIn(":root:has(#th-light:checked)", self.css)

    def test_both_themes_define_the_same_tokens(self):
        light_part, dark_part = self.css.split("@media (prefers-color-scheme:dark)")
        light = _variables(light_part)
        dark = _variables(dark_part.split("}}")[0])
        self.assertEqual(sorted(light), sorted(dark))
        for token in ("bg", "card", "ink", "muted", "accent"):
            self.assertNotEqual(light[token], dark[token], token)

    def test_print_is_light_whatever_is_selected(self):
        self.assertIn("@media print", self.css)
        self.assertIn(":root:has(#th-light:checked),:root:has(#th-dark:checked)", self.css)


class Sections(unittest.TestCase):
    """Every section says what it answers, and every one is reachable from the contents."""

    def test_every_section_has_a_description(self):
        html = render(with_findings())
        anchors = re.findall(r"<h2 id='([a-z]+)'>", html)
        self.assertGreaterEqual(len(anchors), 6)
        for anchor in anchors:
            self.assertTrue(report.DESC.get(anchor), anchor)
            block = html.split("id='%s'" % anchor)[1][:200]
            self.assertIn("<p class='desc'>", block, anchor)
            self.assertIn("href='#%s'" % anchor, html, anchor)

    def test_the_summary_is_linked_too(self):
        self.assertIn("href='#summary'", render())

    def test_legend_uses_catalog_scoring_thresholds(self):
        import copy
        cat = copy.deepcopy(CATALOG)
        cat["scoring"].update(max_score_with_critical=42, min_coverage_above_c=60,
                              max_score_low_coverage=70, min_coverage_for_grade=30)
        ev = evidence()
        results, ctx = engine.evaluate(cat, ev, config(), now=NOW)
        html = report.render(cat, results, engine.score(cat, results), ctx, config(), ev)
        self.assertIn("A critical failure caps it at 42; coverage below 60 % caps it at 70; coverage below 30 %", html)


if __name__ == "__main__":
    unittest.main()
