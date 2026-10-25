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


if __name__ == "__main__":
    unittest.main()
