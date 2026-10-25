"""The audit only reads.

Every request that the audit or the P7 diagnostic sends to the proxy must be a GET without a
body, to a read-only endpoint. /health is excluded on purpose: in LiteLLM it makes a real call
to every configured model.
"""

import contextlib
import copy
import importlib.util
import io
import os
import tempfile
import unittest
from unittest import mock

from fixtures import ROOT
from simulator import ADMIN_KEY, METRICS, NORMAL, SWAGGER, UI_SHELL, Simulator
from litellm_audit import cli
from litellm_audit.collector import Client, collect

READ_ONLY = {"/key/list", "/key/info", "/user/list", "/team/list", "/model/info", "/v2/model/info", "/v1/models",
             "/guardrails/list", "/get/config/callbacks", "/health/readiness", "/openapi.json", "/docs", "/redoc",
             "/metrics", "/ui/", "/ui/login"}
ENV = {"LITELLM_ADMIN_KEY": ADMIN_KEY, "no_proxy": "*", "NO_PROXY": "*"}
# Anonymous answers that open every branch of the probes.
OPEN = {"/key/list": NORMAL["/key/list"], "/docs": SWAGGER, "/metrics": METRICS, "/ui/": UI_SHELL}


def quietly(function, *args):
    out = io.StringIO()
    with mock.patch.dict(os.environ, ENV), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            return function(*args)
        except SystemExit as e:
            return e.code


class ReadOnly(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def assertOnlyReads(self, sim):
        self.assertTrue(sim.calls)
        for method, path, body in sim.calls:
            self.assertEqual((method, body), ("GET", 0), path)
            self.assertIn(path, READ_ONLY)

    def test_full_audit(self):
        with Simulator(anonymous=OPEN) as sim:
            code = quietly(cli.main, ["--url", sim.url, "--output", os.path.join(self.tmp, "a"), "--origin", "external"])
        self.assertEqual(code, 0)
        self.assertOnlyReads(sim)

    def test_versions_that_list_hashes_and_the_v2_fallback(self):
        responses = copy.deepcopy(NORMAL)
        responses["/v2/model/info"] = responses.pop("/model/info")
        full = NORMAL["/key/list"]["keys"]
        with Simulator(responses, listings={"/key/list": ("keys", [k["token"] for k in full], True)},
                       key_info={k["token"]: k for k in full}) as sim:
            ev = collect(Client(sim.url, ADMIN_KEY, timeout=5, retry_wait=0, pause=0))
        self.assertEqual(len(ev["keys"]), 2)
        self.assertOnlyReads(sim)

    def test_p7_diagnostic(self):
        spec = importlib.util.spec_from_file_location("verify_p7", os.path.join(ROOT, "tools", "verify_p7.py"))
        verify_p7 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify_p7)
        with Simulator(anonymous=OPEN) as sim:
            code = quietly(verify_p7.main, ["--url", sim.url, "--origin", "external",
                                            "--output", os.path.join(self.tmp, "p7.json")])
        self.assertEqual(code, 0)
        self.assertOnlyReads(sim)


if __name__ == "__main__":
    unittest.main()
