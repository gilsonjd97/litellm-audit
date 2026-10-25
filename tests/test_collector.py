"""Collection against the simulated proxy: a read that cannot be confirmed must never look like
an empty inventory."""

import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from simulator import ADMIN_KEY, LOGIN_PAGE, METRICS, NORMAL, SWAGGER, TOKENS, UI_SHELL, Raw, Simulator, keys
from litellm_audit import collector
from litellm_audit.collector import Client, CollectionError, collect


def client(sim, **kw):
    kw.setdefault("retry_wait", 0)
    kw.setdefault("pause", 0)
    return Client(sim.url, ADMIN_KEY, timeout=5, **kw)


def run(sim, **kw):
    kw.setdefault("anonymous_probes", False)
    return collect(client(sim), **kw)


def without(path):
    r = copy.deepcopy(NORMAL)
    r.pop(path)
    return r


class CompleteRead(unittest.TestCase):
    def test_reads_every_block(self):
        with Simulator() as sim:
            ev = run(sim)
        self.assertEqual(ev["errors"], {})
        self.assertEqual((len(ev["keys"]), len(ev["users"]), len(ev["teams"]), len(ev["models"])), (2, 2, 1, 2))
        self.assertEqual(ev["callbacks"], {"callbacks": ["langfuse"], "alerts": 1})
        self.assertEqual(ev["version"], {"value": "1.80.0", "source": "/health/readiness"})

    def test_no_secrets_or_token_prefixes_in_the_evidence(self):
        with Simulator() as sim:
            text = json.dumps(collect(client(sim)))
        for token in TOKENS:
            self.assertNotIn(token[:10], text)
        for secret in (ADMIN_KEY, "secret@", "token=abc", "sk-pro"):
            self.assertNotIn(secret, text)

    def test_key_hash_is_a_real_hash(self):
        with Simulator() as sim:
            ev = run(sim)
        self.assertEqual(ev["keys"][0]["hash"], collector.token_hash(TOKENS[0]))
        self.assertEqual(len(ev["keys"][0]["hash"]), 12)

    def test_sanitized_api_base_is_reported(self):
        with Simulator() as sim:
            ev = run(sim)
        self.assertEqual(ev["models"][1]["api_base"], "http://vllm:8000/v1")
        self.assertIn("api_base", ev["notices"])


class FailedRead(unittest.TestCase):
    def test_redirect_is_not_followed_and_the_key_not_forwarded(self):
        with Simulator() as target, Simulator(redirect_to=target.url) as sim:
            with self.assertRaises(CollectionError) as cm:
                run(sim)
            self.assertIn("redirect", str(cm.exception))
            self.assertEqual(target.requests, [])

    def test_gateway_login_page_aborts_the_audit(self):
        r = copy.deepcopy(NORMAL)
        r["/key/list"] = LOGIN_PAGE
        with Simulator(r) as sim, self.assertRaises(CollectionError) as cm:
            run(sim)
        self.assertIn("does not answer like a LiteLLM proxy", str(cm.exception))

    def test_rejected_key_aborts_with_code_2(self):
        with Simulator(statuses={"/key/list": 403}) as sim, self.assertRaises(CollectionError) as cm:
            run(sim)
        self.assertEqual(cm.exception.code, 2)

    def test_html_page_in_a_block_is_an_error_not_an_empty_list(self):
        r = copy.deepcopy(NORMAL)
        r.update({"/model/info": LOGIN_PAGE, "/team/list": LOGIN_PAGE})
        with Simulator(r) as sim:
            ev = run(sim)
        self.assertIsNone(ev["models"])
        self.assertIsNone(ev["teams"])
        self.assertIn("not JSON", ev["errors"]["models"])

    def test_unexpected_shape_is_an_error(self):
        r = copy.deepcopy(NORMAL)
        r["/user/list"] = {"something": 1}
        with Simulator(r) as sim:
            ev = run(sim)
        self.assertIsNone(ev["users"])
        self.assertIn("unexpected response shape", ev["errors"]["users"])

    def test_model_info_falls_back_to_v2(self):
        r = without("/model/info")
        r["/v2/model/info"] = NORMAL["/model/info"]
        with Simulator(r) as sim:
            ev = run(sim)
        self.assertEqual(len(ev["models"]), 2)

    def test_callbacks_without_list_is_an_error(self):
        r = copy.deepcopy(NORMAL)
        r["/get/config/callbacks"] = {"status": "ok"}
        with Simulator(r) as sim:
            ev = run(sim)
        self.assertIsNone(ev["callbacks"])
        self.assertIn("callbacks", ev["errors"])

    def test_truncated_body_is_an_error(self):
        with Simulator() as sim, mock.patch.object(collector, "MAX_BODY", 50):
            r = client(sim).get("/model/info")
        self.assertTrue(r.truncated)
        self.assertIn("truncated", collector.read_json(r, "/model/info")[1])


class Pagination(unittest.TestCase):
    def test_total_pages(self):
        with Simulator(listings={"/key/list": ("keys", keys(250), True)}) as sim:
            ev = run(sim)
        self.assertEqual(len(ev["keys"]), 250)

    def test_without_total_pages_reads_until_an_empty_page(self):
        with Simulator(listings={"/key/list": ("keys", keys(250), False)}) as sim:
            ev = run(sim)
        self.assertEqual(len(ev["keys"]), 250)
        self.assertNotIn("keys", ev["errors"])

    def test_server_page_size_below_the_requested_one(self):
        items = keys(120)
        with Simulator(listings={"/key/list": ("keys", items, False)}) as sim:
            with mock.patch.object(collector, "PAGE_SIZE", 50):
                ev = run(sim)
        self.assertEqual(len(ev["keys"]), 120)

    def test_ignored_pagination_with_a_full_page_is_an_error(self):
        with Simulator(listings={"/key/list": ("keys", keys(150), False)}, ignore_pages=True) as sim:
            ev = run(sim)
        self.assertIsNone(ev["keys"])
        self.assertIn("ignores pagination", ev["errors"]["keys"])

    def test_unpaginated_short_listing_is_complete(self):
        with Simulator(listings={"/key/list": ("keys", keys(3), False)}, ignore_pages=True) as sim:
            ev = run(sim)
        self.assertEqual(len(ev["keys"]), 3)

    def test_more_items_than_the_limit_is_an_error(self):
        with Simulator(listings={"/key/list": ("keys", keys(150), True)}) as sim:
            ev = run(sim, max_items=100)
        self.assertIsNone(ev["keys"])
        self.assertIn("--max-items", ev["errors"]["keys"])

    def test_failure_on_a_later_page_is_an_error(self):
        class Flaky(Simulator):
            def _page(self, path, query):
                if query.get("page") == "2":
                    return Raw(500, {"error": "boom"}, "application/json")
                return super()._page(path, query)
        with Flaky(listings={"/key/list": ("keys", keys(150), True)}) as sim:
            ev = run(sim)
        self.assertIsNone(ev["keys"])
        self.assertIn("page 2", ev["errors"]["keys"])

    def test_duplicates_are_counted_once(self):
        r = copy.deepcopy(NORMAL)
        r["/key/list"]["keys"].append(copy.deepcopy(r["/key/list"]["keys"][0]))
        with Simulator(r) as sim:
            ev = run(sim)
        self.assertEqual(len(ev["keys"]), 2)
        self.assertIn("duplicate_keys", ev["notices"])


class HashOnlyListings(unittest.TestCase):
    def setUp(self):
        full = NORMAL["/key/list"]["keys"]
        self.listing = {"/key/list": ("keys", [k["token"] for k in full], True)}
        self.info = {k["token"]: k for k in full}

    def test_key_info_completes_the_inventory(self):
        with Simulator(listings=self.listing, key_info=self.info) as sim:
            ev = run(sim)
            self.assertEqual(sim.count("/key/info"), 2)
        self.assertEqual([k["key_alias"] for k in ev["keys"]], ["app-web", None])

    def test_above_the_limit_no_calls_are_made(self):
        with Simulator(listings=self.listing, key_info=self.info) as sim:
            ev = run(sim, max_key_info=1)
            self.assertEqual(sim.count("/key/info"), 0)
        self.assertIn("--max-key-info", ev["errors"]["keys"])

    def test_partial_failure_is_an_error(self):
        self.info.pop(TOKENS[1])
        with Simulator(listings=self.listing, key_info=self.info) as sim:
            ev = run(sim)
        self.assertIsNone(ev["keys"])
        self.assertIn("1 of 2", ev["errors"]["keys"])


class DeadAddress(unittest.TestCase):
    """An unreachable address (typically IPv6) must delay the audit once, not on every request."""

    DEAD = ("192.0.2.1", 443)

    def run_with_dead_first_address(self, sim, paths=("/key/list", "/user/list", "/team/list")):
        import socket
        attempts = []

        class Socket(socket.socket):
            def connect(self, address):
                attempts.append(address[0])
                if address[0] == DeadAddress.DEAD[0]:
                    raise TimeoutError("timed out")
                super().connect(address)

        good = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", sim.port))
        dead = (socket.AF_INET, socket.SOCK_STREAM, 6, "", self.DEAD)
        cli = Client("http://litellm.test:%d" % sim.port, ADMIN_KEY, timeout=5, retry_wait=0, pause=0)
        with mock.patch.object(collector.socket, "getaddrinfo", return_value=[dead, good]), \
                mock.patch.object(collector.socket, "socket", Socket):
            statuses = [cli.get(p).status for p in paths]
        return cli, attempts, statuses

    def test_the_dead_address_is_tried_once_for_all_requests(self):
        with Simulator() as sim:
            cli, attempts, statuses = self.run_with_dead_first_address(sim)
        self.assertEqual(statuses, [200, 200, 200])
        self.assertEqual(attempts.count("192.0.2.1"), 1)
        self.assertEqual(attempts.count("127.0.0.1"), 3)
        self.assertEqual(cli.memory["bad"], [self.DEAD])

    def test_collect_reports_the_skipped_address(self):
        with Simulator() as sim:
            cli = Client(sim.url, ADMIN_KEY, timeout=5, retry_wait=0, pause=0)
            cli.memory["bad"].append(("2001:db8::1", 443, 0, 0))
            ev = collect(cli, anonymous_probes=False)
        self.assertIn("2001:db8::1", ev["notices"]["unreachable_address"])

    def test_a_recovered_address_is_forgotten(self):
        import socket
        with Simulator() as sim:
            addresses = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", sim.port))]
            memory = {"good": None, "bad": [("127.0.0.1", sim.port)]}
            with mock.patch.object(collector.socket, "getaddrinfo", return_value=addresses):
                collector._connect("litellm.test", sim.port, 5, memory).close()
        self.assertEqual(memory["bad"], [])
        self.assertEqual(memory["good"], ("127.0.0.1", sim.port))


@unittest.skipUnless(shutil.which("openssl"), "openssl is needed to create a test certificate")
class HTTPS(unittest.TestCase):
    """The HTTPS path against a real local TLS server, with a throwaway certificate."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cert, cls.key = (os.path.join(cls.tmp.name, n) for n in ("cert.pem", "key.pem"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.key, "-out", cls.cert,
                        "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                       check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def trusting(self, sim):
        cli = Client(sim.url, ADMIN_KEY, timeout=5, retry_wait=0, pause=0)
        cli.ctx.load_verify_locations(self.cert)
        return cli

    def test_audit_over_https_with_a_trusted_certificate(self):
        with Simulator(tls=(self.cert, self.key)) as sim:
            ev = collect(self.trusting(sim), anonymous_probes=False)
        self.assertEqual(ev["errors"], {})
        self.assertEqual(len(ev["keys"]), 2)

    def test_untrusted_certificate_is_a_connection_failure_not_data(self):
        with Simulator(tls=(self.cert, self.key)) as sim:
            r = Client(sim.url, ADMIN_KEY, timeout=5).get("/key/list")
        self.assertIsNone(r.status)
        self.assertIn("CERTIFICATE_VERIFY_FAILED", r.text)

    def test_insecure_skips_verification(self):
        with Simulator(tls=(self.cert, self.key)) as sim:
            self.assertEqual(Client(sim.url, ADMIN_KEY, timeout=5, insecure=True).get("/key/list").status, 200)

    def test_tls_info_reads_the_certificate_through_the_same_connection_code(self):
        with Simulator(tls=(self.cert, self.key)) as sim:
            info = collector.tls_info(sim.url, 5)
        self.assertIs(info["valid"], False)
        self.assertIn("certificate verify failed", info["error"])

    def test_localhost_falls_back_from_a_refused_ipv6_address(self):
        with Simulator(tls=(self.cert, self.key)) as sim:
            cli = self.trusting(sim)
            self.assertEqual(cli.get("/key/list").status, 200)
            self.assertEqual(cli.get("/user/list").status, 200)


class Retries(unittest.TestCase):
    def test_retries_after_429(self):
        with Simulator(throttle={"/team/list": 2}) as sim:
            ev = run(sim)
            self.assertEqual(sim.count("/team/list"), 3)
        self.assertEqual(len(ev["teams"]), 1)

    def test_persistent_429_ends_as_an_error(self):
        with Simulator(throttle={"/team/list": 10}) as sim:
            ev = collect(client(sim, retries=2), anonymous_probes=False)
            self.assertEqual(sim.count("/team/list"), 3)
        self.assertIn("HTTP 429", ev["errors"]["teams"])


class Version(unittest.TestCase):
    def collect_with(self, **changes):
        r = copy.deepcopy(NORMAL)
        r["/health/readiness"] = {"status": "healthy", "db": "connected"}
        headers = changes.pop("headers", None)
        r.update(changes)
        with Simulator(r, headers=headers) as sim:
            return run(sim)

    def test_from_openapi(self):
        ev = self.collect_with(**{"/openapi.json": {"info": {"title": "LiteLLM API", "version": "1.82.8"}, "paths": {}}})
        self.assertEqual(ev["version"]["value"], "1.82.8")
        self.assertIn("version", ev["notices"])

    def test_from_header(self):
        ev = self.collect_with(headers={"x-litellm-version": "1.81.0"})
        self.assertEqual(ev["version"], {"value": "1.81.0", "source": "x-litellm-version header"})

    def test_invalid_value_is_discarded(self):
        ev = self.collect_with(**{"/openapi.json": {"info": "latest", "paths": {}}})
        self.assertIsNone(ev["version"]["value"])
        ev = self.collect_with(**{"/openapi.json": {"info": {"version": "latest"}, "paths": {}}})
        self.assertIn("latest", ev["errors"]["version"])


class AnonymousProbes(unittest.TestCase):
    def test_closed_proxy(self):
        with Simulator() as sim:
            ev = collect(client(sim))
        self.assertTrue(all(p["status"] == 401 and not p["content"] for p in ev["anonymous"].values()))
        self.assertEqual(ev["unknown_key"]["status"], 401)

    def test_gateway_login_page_is_not_the_route(self):
        pages = {r: LOGIN_PAGE for r in ("/key/list", "/user/list", "/team/list")}
        with Simulator(anonymous=pages) as sim:
            ev = collect(client(sim))
        self.assertEqual(ev["anonymous"]["/key/list"], {"status": 200, "content": False, "location": None,
                                                        "litellm": False})

    def test_open_routes_are_recognized(self):
        pages = {"/key/list": NORMAL["/key/list"], "/docs": SWAGGER, "/metrics": METRICS, "/ui/": UI_SHELL}
        with Simulator(anonymous=pages) as sim:
            ev = collect(client(sim))
        anon = ev["anonymous"]
        self.assertTrue(anon["/key/list"]["content"] and anon["/docs"]["content"] and anon["/metrics"]["content"])
        self.assertTrue(anon["/metrics"]["litellm"])
        self.assertEqual((ev["ui"]["status"], ev["ui"]["title"]), (200, "LiteLLM Dashboard"))

    def test_http_downgrade(self):
        ui = {"login_status": 307, "login_location": "http://litellm.example.com/ui/login/"}
        self.assertEqual(collector.http_downgrade("https://litellm.example.com", ui), "http://litellm.example.com/ui/login/")
        self.assertIsNone(collector.http_downgrade("http://litellm.example.com", ui))


class Sanitizing(unittest.TestCase):
    def test_secret_state(self):
        cases = {None: "absent", "": "absent", "os.environ/OPENAI_KEY": "reference", "sk-pro********": "masked",
                 "sk-...xyz": "masked", "none": "placeholder", "EMPTY": "placeholder", "gsk_short123": "plaintext",
                 "sk-local-0123456789abcdefghij": "plaintext"}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(collector.secret_state(value), expected)

    def test_sanitize_url(self):
        self.assertEqual(collector.sanitize_url("http://u:p@vllm:8000/v1?token=x#f"), ("http://vllm:8000/v1", True))
        self.assertEqual(collector.sanitize_url("https://api.openai.com/v1"), ("https://api.openai.com/v1", False))
        self.assertEqual(collector.sanitize_url("http://[::1]:8000/v1"), ("http://[::1]:8000/v1", False))

    def test_tls_check_respects_one_overall_time_limit(self):
        """Several unreachable addresses must not multiply the wait."""
        import socket
        import time

        class Hanging(socket.socket):
            def connect(self, address):
                time.sleep(self.gettimeout())
                raise TimeoutError("timed out")

        addresses = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.%d" % i, 443)) for i in range(1, 6)]
        with mock.patch.object(collector.socket, "getaddrinfo", return_value=addresses), \
                mock.patch.object(collector.socket, "socket", Hanging):
            start = time.monotonic()
            res = collector.tls_info("https://litellm.test", 1)
        self.assertLess(time.monotonic() - start, 2.5)
        self.assertIn("TimeoutError", res["connection_error"])

    def test_a_dead_first_address_does_not_hide_a_working_one(self):
        import socket
        attempts = []

        class FirstDead(socket.socket):
            def connect(self, address):
                attempts.append(address[0])
                if address[0] == "2001:db8::1":
                    raise TimeoutError("timed out")

        addresses = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 443, 0, 0)),
                     (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.7", 443))]
        with mock.patch.object(collector.socket, "getaddrinfo", return_value=addresses), \
                mock.patch.object(collector.socket, "socket", FirstDead):
            s = collector._connect("litellm.test", 443, 20)
        s.close()
        self.assertEqual(attempts, ["2001:db8::1", "192.0.2.7"])

    def test_one_dead_address_is_capped_below_the_total_timeout(self):
        import socket
        seen = []

        class Recording(socket.socket):
            def connect(self, address):
                seen.append(self.gettimeout())
                raise TimeoutError("timed out")

        addresses = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))]
        with mock.patch.object(collector.socket, "getaddrinfo", return_value=addresses), \
                mock.patch.object(collector.socket, "socket", Recording):
            with self.assertRaises(TimeoutError) as cm:
                collector._connect("litellm.test", 443, 20)
        self.assertEqual(seen, [collector.ADDRESS_TIMEOUT])
        self.assertIn("192.0.2.1: TimeoutError", str(cm.exception))

    def test_progress_steps_are_reported(self):
        steps = []
        with Simulator() as sim:
            collect(client(sim), progress=steps.append)
        self.assertEqual(steps[0], "Connecting to %s" % sim.url)
        self.assertIn("Checking the TLS certificate", steps)
        self.assertIn("Reading teams, models, guardrails and callbacks", steps)
        self.assertIn("  → 2 keys", steps)
        self.assertIn("  → 2 users", steps)
        self.assertIn("  → 1 team", steps)
        self.assertIn("  → 2 model deployments", steps)
        self.assertIn("  → TLS not used (the URL is http)", steps)
        self.assertEqual(steps[-1], "  → callbacks read")

    def test_tls_step_reports_each_outcome(self):
        cases = [({"scheme": "https", "valid": True, "tls_version": "TLSv1.3", "days_to_expiry": 80},
                  "certificate valid, TLSv1.3, expires in 80 days"),
                 ({"scheme": "https", "valid": False, "error": "self-signed"}, "certificate NOT valid: self-signed"),
                 ({"scheme": "https", "connection_error": "TimeoutError: no address answered"},
                  "certificate could not be inspected: TimeoutError: no address answered"),
                 ({"scheme": "https", "skipped": "run with --insecure"}, "certificate not checked (run with --insecure)"),
                 ({"scheme": "https", "via_proxy": "http://egress:3128"},
                  "certificate not checked (requests go through the proxy http://egress:3128)")]
        for tls, expected in cases:
            self.assertEqual(collector.describe_tls(tls), expected)

    def test_unread_blocks_are_reported_as_such(self):
        steps = []
        with Simulator(statuses={"/guardrails/list": 500}) as sim:
            collect(client(sim), progress=steps.append)
        self.assertTrue(any(s.startswith("  → guardrails NOT read: /guardrails/list: HTTP 500") for s in steps))

    def test_every_request_is_traced_without_secrets(self):
        calls = []
        with Simulator() as sim:
            collect(Client(sim.url, ADMIN_KEY, timeout=5, retry_wait=0, pause=0,
                           trace=lambda *call: calls.append(call)))
        paths = [c[0] for c in calls]
        self.assertEqual(len(paths), len(sim.requests))
        self.assertEqual({c[2] for c in calls}, {"audit key", "no credentials", "invented key"})
        self.assertNotIn(ADMIN_KEY, repr([c[:3] + c[4:] for c in calls]))

    def test_tls_info_with_insecure_or_proxy(self):
        self.assertEqual(collector.tls_info("https://litellm.test", 1, verify=False)["skipped"], "run with --insecure")
        with mock.patch.dict(os.environ, {"https_proxy": "http://egress:3128", "no_proxy": ""}):
            self.assertEqual(collector.tls_info("https://litellm.test", 1)["via_proxy"], "http://egress:3128")


if __name__ == "__main__":
    unittest.main()
