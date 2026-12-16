"""Command line: exit codes, output files, run metadata, comparison and input errors.

The subprocess tests run `python -m litellm_audit` from the checkout, or the installed
command when LITELLM_AUDIT_CMD points to it (to test a non-editable install).
"""

import contextlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from fixtures import ROOT
from simulator import ADMIN_KEY, NORMAL, Simulator
from litellm_audit import SCHEMA, __version__, cli
from litellm_audit.privacy import pseudonym, pseudonymize

ENV = {"LITELLM_ADMIN_KEY": ADMIN_KEY, "no_proxy": "*", "NO_PROXY": "*"}
COMMAND = os.environ.get("LITELLM_AUDIT_CMD")


def run_main(args, env=ENV):
    out = io.StringIO()
    with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            code = cli.main(args)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue()


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class WithOutput(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.output = os.path.join(self.tmp, "audits")

    def file(self, prefix):
        return os.path.join(self.output, next(f for f in sorted(os.listdir(self.output)) if f.startswith(prefix)))

    def audit(self, sim, *extra, env=ENV):
        return run_main(["--url", sim.url, "--output", self.output, *extra], env=env)


class FullRun(WithOutput):
    def test_files_permissions_and_contract(self):
        with Simulator() as sim:
            code, out = self.audit(sim, "--origin", "internal")
        self.assertEqual(code, 0, out)
        self.assertEqual(stat.S_IMODE(os.stat(self.output).st_mode), 0o700)
        names = sorted(os.listdir(self.output))
        self.assertEqual([n.split("_")[0] for n in names], ["evidence", "report", "results"])
        for name in names:
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.output, name)).st_mode), 0o600, name)
        results = read_json(self.file("results"))
        self.assertEqual((results["schema"], results["tool_version"], results["origin"]), (SCHEMA, __version__, "internal"))
        self.assertEqual(results["run"]["flags"]["insecure"], False)
        self.assertEqual(len(results["run"]["catalog"]["sha256"]), 64)
        self.assertEqual(read_json(self.file("evidence"))["meta"]["schema"], SCHEMA)

    def test_outputs_hold_no_secrets_and_no_derived_data(self):
        with Simulator() as sim:
            self.audit(sim)
        for prefix in ("evidence", "results", "report"):
            with open(self.file(prefix), encoding="utf-8") as f:
                text = f.read()
            for secret in (ADMIN_KEY, "sk-aaaaaaa", "secret@", "token=abc"):
                self.assertNotIn(secret, text, prefix)
        self.assertNotIn("is_local", read_json(self.file("evidence"))["models"][0])

    def test_console_separates_issues_from_notes(self):
        r = dict(NORMAL)
        r["/health/readiness"] = {"status": "healthy", "db": "connected"}
        r["/openapi.json"] = {"info": {"version": "1.80.0"}, "paths": {}}
        with Simulator(r, statuses={"/guardrails/list": 500}) as sim:
            code, out = self.audit(sim)
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"Issue guardrails: /guardrails/list: HTTP 500")
        self.assertRegex(out, r"Note version: The version was read from /openapi.json")
        self.assertIn("Not covered by this version", out)

    def test_pseudonymize(self):
        with Simulator() as sim:
            code, out = self.audit(sim, "--pseudonymize")
        self.assertEqual(code, 0, out)
        for prefix in ("evidence", "results", "report"):
            with open(self.file(prefix), encoding="utf-8") as f:
                self.assertNotIn("@example.com", f.read(), prefix)
        self.assertIn(pseudonym("ana@example.com"), json.dumps(read_json(self.file("evidence"))))
        self.assertTrue(read_json(self.file("results"))["run"]["flags"]["pseudonymize"])

    def test_second_audit_in_the_same_second_is_kept(self):
        # Two audits captured in the same second are both real: the second is written next to
        # the first with a suffix, and the first is left byte for byte as it was.
        with Simulator() as sim, mock.patch.object(cli, "_stamp", return_value="20990101_000000Z"):
            self.assertEqual(self.audit(sim)[0], 0)
            first = {p: self.file(p) for p in ("evidence", "results", "report")}
            before = {}
            for prefix, path in first.items():
                with open(path, encoding="utf-8") as f:
                    before[prefix] = f.read()
            code, out = self.audit(sim)
        self.assertEqual(code, 0, out)
        self.assertIn("already used the stamp 20990101_000000Z", out)
        self.assertIn("suffix _2", out)
        for prefix, path in first.items():
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), before[prefix], prefix)
        names = sorted(os.listdir(self.output))
        self.assertEqual(len(names), 6)
        for prefix in ("evidence", "results", "report"):
            self.assertEqual(sum(1 for n in names if n.startswith(prefix)), 2, prefix)
        self.assertTrue(all("20990101_000000Z_2." in n for n in names if n.count("_2.")))
        self.assertEqual(read_json(self.file("results"))["score"]["score"] is not None, True)

    def test_a_third_audit_in_the_same_second_gets_the_next_suffix(self):
        with Simulator() as sim, mock.patch.object(cli, "_stamp", return_value="20990101_000000Z"):
            for _ in range(3):
                self.assertEqual(self.audit(sim)[0], 0)
        names = sorted(os.listdir(self.output))
        self.assertEqual(len(names), 9)
        reports = [n for n in names if n.startswith("report_")]
        self.assertEqual(reports, ["report_20990101_000000Z.html", "report_20990101_000000Z_2.html",
                                   "report_20990101_000000Z_3.html"])

    def test_a_half_written_stamp_does_not_block_the_next_audit(self):
        # An earlier run that died after its first file leaves one file, not a whole set.
        os.makedirs(self.output, exist_ok=True)
        leftover = os.path.join(self.output, "evidence_20990101_000000Z.json")
        with open(leftover, "w", encoding="utf-8") as f:
            f.write("{}")
        with Simulator() as sim, mock.patch.object(cli, "_stamp", return_value="20990101_000000Z"):
            code, out = self.audit(sim)
        self.assertEqual(code, 0, out)
        with open(leftover, encoding="utf-8") as f:
            self.assertEqual(f.read(), "{}")
        names = sorted(os.listdir(self.output))
        self.assertEqual(len(names), 4)
        self.assertEqual(sum(1 for n in names if n.endswith("_2.json") or "_2." in n), 3)

    def test_stamp_is_the_capture_instant_in_utc(self):
        self.assertEqual(cli._stamp({"meta": {"date": "2026-10-23T12:37:25+02:00"}}), "20261023_103725Z")

    def test_unwritable_output_is_an_input_error(self):
        if os.geteuid() == 0:
            self.skipTest("root ignores the permission bits")
        os.makedirs(self.output, exist_ok=True)
        os.chmod(self.output, 0o500)
        self.addCleanup(os.chmod, self.output, 0o700)
        with Simulator() as sim:
            code, out = self.audit(sim)
        self.assertEqual(code, 2, out)
        self.assertIn("Cannot write to the output folder", out)
        self.assertEqual(os.listdir(self.output), [])

    def test_a_write_that_fails_leaves_no_partial_set(self):
        # A full disk must not leave a truncated evidence file that looks like an audit.
        real = os.fdopen
        calls = []

        def flaky(fd, *a, **k):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError(28, "No space left on device")
            return real(fd, *a, **k)

        with Simulator() as sim, mock.patch("os.fdopen", side_effect=flaky):
            code, out = self.audit(sim)
        self.assertEqual(code, 2, out)
        self.assertIn("No space left on device", out)
        self.assertEqual(os.listdir(self.output) if os.path.isdir(self.output) else [], [])

    def test_claim_leaves_nothing_behind_when_a_name_is_taken(self):
        os.makedirs(self.output, exist_ok=True)
        taken = os.path.join(self.output, "results_x.json")
        with open(taken, "w", encoding="utf-8") as f:
            f.write("keep")
        paths = {"evidence": os.path.join(self.output, "evidence_x.json"),
                 "results": taken, "report": os.path.join(self.output, "report_x.html")}
        self.assertIsNone(cli._claim(paths))
        self.assertEqual(os.listdir(self.output), ["results_x.json"])
        with open(taken, encoding="utf-8") as f:
            self.assertEqual(f.read(), "keep")


class Logging(WithOutput):
    def test_default_output_shows_the_steps_not_every_request(self):
        with Simulator() as sim:
            code, out = self.audit(sim, "--origin", "external")
        self.assertEqual(code, 0)
        for text in ("origin external (declared; the tool cannot verify where it runs from)", "Probing routes without credentials",
                     "Reading keys", "→ 2 keys", "Evaluating 88 controls (use -v to list each one)", "Scoring",
                     "Writing the report"):
            self.assertIn(text, out)
        self.assertNotIn("GET /key/list", out)
        self.assertNotIn("[ 1/88]", out)

    def test_verbose_shows_each_request_and_each_control(self):
        with Simulator() as sim:
            code, out = self.audit(sim, "-v")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"GET /key/list page 1 \[audit key\] → 200 · \d+ ms")
        self.assertRegex(out, r"GET /key/list \[invented key\] → 401")
        self.assertRegex(out, r"GET /ui/ \[no credentials\] → 401")
        self.assertIn("[ 1/88] D1.01", out)
        self.assertIn("[88/88] D10.06", out)
        self.assertRegex(out, r"D3\.01\s+fail/high\s+Keys have an expiry date")
        self.assertIn("↳ Active keys without expiry", out)

    def test_log_file_has_timestamps_is_private_and_holds_no_secrets(self):
        path = os.path.join(self.tmp, "audit.log")
        with Simulator() as sim:
            code, out = self.audit(sim, "--log", path)
            self.assertEqual(self.audit(sim, "--log", path)[0], 0)  # a second audit appends to the log
        self.assertEqual(code, 0)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertRegex(text, r"(?m)^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d DETAIL GET /key/list")
        self.assertEqual(text.count("STEP   litellm-audit"), 2)
        self.assertEqual(text.count("END    finished after"), 2)
        self.assertIn("[88/88] D10.06", text)
        self.assertNotIn("GET /key/list", out)
        for secret in (ADMIN_KEY, "sk-aaaaaaa", "Bearer", "secret@", "token=abc"):
            self.assertNotIn(secret, text)

    def test_unwritable_log_is_an_input_error(self):
        code, out = run_main(["--url", "http://127.0.0.1:9", "--log", "/nonexistent-folder/audit.log"])
        self.assertEqual(code, 2)
        self.assertIn("Cannot write the log file", out)

    def test_personal_data_notice_unless_pseudonymized(self):
        with Simulator() as sim:
            code, out = self.audit(sim)
            _, out_pseudo = run_main(["--url", sim.url, "--output", os.path.join(self.tmp, "p"), "--pseudonymize"])
        self.assertEqual(code, 0)
        self.assertIn("contain personal data (2 user e-mail addresses, 0 key aliases that are e-mail addresses)", out)
        self.assertNotIn("contain personal data", out_pseudo)
        self.assertIn("contain personal data", json.dumps(read_json(self.file("results"))["notices"]))


class Comparison(WithOutput):
    def test_compare_with_an_earlier_audit(self):
        with Simulator() as sim:
            self.audit(sim)
            earlier = self.file("results")
            with mock.patch.object(cli, "_stamp", return_value="20990101_000000Z"):
                code, out = self.audit(sim, "--compare", earlier, "--origin", "external")
        self.assertEqual(code, 0, out)
        self.assertIn("Since the earlier audit", out)
        self.assertIn("vantage point", out)

    def test_other_schema_is_refused(self):
        earlier = os.path.join(self.tmp, "old.json")
        with open(earlier, "w") as f:
            json.dump({"schema": 1, "controls": [{"id": "D3.01", "state": "pass"}]}, f)
        code, out = run_main(["--url", "http://127.0.0.1:9", "--compare", earlier, "--output", self.output])
        self.assertEqual(code, 2)
        self.assertIn("schema 1", out)

    def test_malformed_file_without_traceback(self):
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w") as f:
            f.write('{"controls": "not a list"}')
        code, out = run_main(["--url", "http://127.0.0.1:9", "--compare", bad, "--output", self.output])
        self.assertEqual(code, 2)
        self.assertIn("expected format", out)
        self.assertNotIn("Traceback", out)


class ExitCodes(WithOutput):
    def test_score_below_threshold_is_1(self):
        with Simulator() as sim:
            code, out = self.audit(sim, "--fail-under", "100")
        self.assertEqual(code, 1, out)

    def test_no_grade_is_1(self):
        failing = {r: 500 for r in ("/user/list", "/team/list", "/model/info", "/v2/model/info", "/guardrails/list",
                                    "/get/config/callbacks")}
        with Simulator(statuses=failing) as sim:
            code, out = self.audit(sim, "--no-anonymous-probes")
        self.assertEqual(code, 1, out)
        self.assertIn("no grade", out)

    def test_no_inventory_is_2_and_writes_nothing(self):
        empty = dict(NORMAL, **{"/key/list": {"keys": []}, "/user/list": {"users": []}, "/team/list": [],
                                "/model/info": {"data": []}})
        with Simulator(empty) as sim:
            code, out = self.audit(sim)
        self.assertEqual(code, 2)
        self.assertIn("No score is issued", out)
        self.assertFalse(os.path.exists(self.output))

    def test_unreachable_proxy_is_2(self):
        code, out = run_main(["--url", "http://127.0.0.1:9", "--timeout", "2", "--output", self.output])
        self.assertEqual(code, 2, out)
        self.assertFalse(os.path.exists(self.output))

    def test_rejected_key_is_2(self):
        with Simulator() as sim:
            code, out = self.audit(sim, env=dict(ENV, LITELLM_ADMIN_KEY="sk-other"))
        self.assertEqual(code, 2)
        self.assertIn("administrator", out)


class Interruption(WithOutput):
    def test_ctrl_c_exits_130_without_traceback_or_files(self):
        out = io.StringIO()
        with mock.patch.object(cli.collector, "collect", side_effect=KeyboardInterrupt), \
                mock.patch.dict(os.environ, ENV), contextlib.redirect_stderr(out), \
                mock.patch.object(sys, "argv", ["litellm-audit", "--url", "http://127.0.0.1:9",
                                                "--output", self.output]):
            with self.assertRaises(SystemExit) as cm:
                cli.run()
        self.assertEqual(cm.exception.code, 130)
        self.assertIn("no files were written", out.getvalue())
        self.assertNotIn("Traceback", out.getvalue())
        self.assertFalse(os.path.exists(self.output))

    def test_steps_are_printed_to_stderr(self):
        with Simulator() as sim:
            code, out = self.audit(sim)
        self.assertEqual(code, 0)
        self.assertIn("· Checking the TLS certificate", out)


class InputErrors(WithOutput):
    def test_key_as_argument_is_refused(self):
        code, out = run_main(["--url", "http://127.0.0.1:9", "--key", "sk-x"])
        self.assertEqual(code, 2)
        self.assertIn("LITELLM_ADMIN_KEY", out)

    def test_out_of_range_values(self):
        for extra in (["--timeout", "0"], ["--timeout", "9999"], ["--fail-under", "150"], ["--retries", "-1"]):
            with self.subTest(extra=extra):
                code, out = run_main(["--url", "http://127.0.0.1:9", *extra])
                self.assertEqual(code, 2)
                self.assertNotIn("Traceback", out)

    def test_plain_http_to_an_external_host_is_refused(self):
        code, out = run_main(["--url", "http://litellm.example.com", "--output", self.output])
        self.assertEqual(code, 2)
        self.assertIn("plain HTTP", out)

    def test_url_with_credentials_or_query_is_refused_without_echoing_secret(self):
        for bad_url in ("https://admin:supersecret@litellm.example.com", "https://litellm.example.com?token=supersecret"):
            with self.subTest(url=bad_url):
                code, out = run_main(["--url", bad_url, "--output", self.output])
                self.assertEqual(code, 2)
                self.assertIn("must not contain credentials", out)
                self.assertNotIn("supersecret", out)

    def test_invalid_json_without_traceback(self):
        bad = os.path.join(self.tmp, "bad.json")
        with open(bad, "w") as f:
            f.write("{not json")
        code, out = run_main(["--url", "http://127.0.0.1:9", "--config", bad])
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", out)
        self.assertNotIn("Traceback", out)

    def test_invalid_catalog_stops_before_any_request(self):
        with open(os.path.join(ROOT, "litellm_audit", "catalog.json"), encoding="utf-8") as f:
            catalog = json.load(f)
        catalog["controls"][0]["severity"] = {"local": "high"}
        path = os.path.join(self.tmp, "catalog.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(catalog, f)
        with Simulator() as sim:
            code, out = self.audit(sim, "--catalog", path)
        self.assertEqual(code, 2)
        self.assertIn("D1.01", out)
        self.assertEqual(sim.requests, [])

    def test_catalog_summary(self):
        code, out = run_main(["--catalog-summary"])
        self.assertEqual(code, 0)
        self.assertIn("88 controls", out)


class Subprocess(unittest.TestCase):
    """As it is really used: environment variables, exit codes, files and permissions."""

    def run_command(self, url, output, key=ADMIN_KEY, extra=()):
        env = dict(os.environ, LITELLM_ADMIN_KEY=key, PYTHONIOENCODING="utf-8", no_proxy="*", NO_PROXY="*")
        base = [COMMAND] if COMMAND else [sys.executable, "-m", "litellm_audit"]
        return subprocess.run(base + ["--url", url, "--output", output, *extra], capture_output=True, text=True,
                              env=env, timeout=120, cwd=os.path.dirname(output) if COMMAND else ROOT)

    def test_exit_codes(self):
        with Simulator() as sim, tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "audits")
            done = self.run_command(sim.url, output)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertTrue(all(stat.S_IMODE(os.stat(os.path.join(output, f)).st_mode) == 0o600
                                for f in os.listdir(output)))
            self.assertEqual(self.run_command(sim.url, os.path.join(tmp, "b"), extra=("--fail-under", "100")).returncode, 1)
            refused = self.run_command(sim.url, os.path.join(tmp, "c"), key="sk-invented")
            self.assertEqual(refused.returncode, 2)
            self.assertFalse(os.path.exists(os.path.join(tmp, "c")))

    def test_version(self):
        base = [COMMAND] if COMMAND else [sys.executable, "-m", "litellm_audit"]
        done = subprocess.run(base + ["--version"], capture_output=True, text=True, cwd=ROOT, timeout=60)
        self.assertEqual(done.stdout.strip(), "litellm-audit %s" % __version__)


class Documentation(unittest.TestCase):
    def test_readme_matches_the_catalog(self):
        with open(os.path.join(ROOT, "litellm_audit", "catalog.json"), encoding="utf-8") as f:
            catalog = json.load(f)
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        m = re.search(r"(\d+) controls \((\d+) checked through the API\)", readme)
        self.assertIsNotNone(m, "the README must state «N controls (M checked through the API)»")
        self.assertEqual((int(m.group(1)), int(m.group(2))),
                         (len(catalog["controls"]), sum(c["source"] == "api" for c in catalog["controls"])))


class Privacy(unittest.TestCase):
    def test_pseudonyms_are_stable_and_salted(self):
        self.assertEqual(pseudonym("Ana@Example.com"), pseudonym("ana@example.com"))
        self.assertNotEqual(pseudonym("ana@example.com", "salt"), pseudonym("ana@example.com"))
        self.assertNotIn("@", json.dumps(pseudonymize({"ana@example.com": ["key of ana@example.com", 3]})))


if __name__ == "__main__":
    unittest.main()
