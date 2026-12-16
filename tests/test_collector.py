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

    def test_a_trailing_slash_redirect_is_followed_to_the_plain_address(self):
        # The operator's deployment: both UI pages answer over https, but the app writes the 307
        # from /ui/login as an absolute http:// URL (no X-Forwarded-Proto), and port 80 only
        # redirects back to https. The probe must see exactly that and call it the lesser case.
        plain_back = Raw(301, "", "text/html", {"Location": "https://localhost/ui/login/"})
        with Simulator(anonymous={"/ui/login/": plain_back}) as plain:
            down = "http://localhost:%d/ui/login/" % plain.port
            ui = {"/ui/": UI_SHELL, "/ui/login/": LOGIN_PAGE,
                  "/ui/login": Raw(307, "", "text/html", {"Location": down})}
            with Simulator(tls=(self.cert, self.key), anonymous=ui) as sim:
                cli = self.trusting(sim)
                rows = []
                cli.trace = lambda *row: rows.append(row)
                ev = collect(cli, anonymous_probes=True)
        self.assertEqual(ev["ui"]["status"], 200)
        self.assertEqual(ev["ui"]["login_status"], 200)
        self.assertEqual(ev["ui"]["login_plain_refs"], [])
        self.assertIsNone(ev["ui"]["hsts"])
        self.assertEqual((ev["ui"]["http_downgrade"], ev["ui"]["http_downgrade_trailing"]), (down, True))
        self.assertEqual(ev["ui"]["plain"]["status"], 301)
        self.assertEqual(ev["ui"]["plain"]["location"], "https://localhost/ui/login/")
        self.assertIs(ev["ui"]["plain"]["serves_content"], False)
        # The plain end was asked once, without credentials.
        self.assertEqual([r[:2] for r in plain.requests if r[0] == "/ui/login/"],
                         [("/ui/login/", {})])
        self.assertEqual([r[2] for r in plain.requests if r[0] == "/ui/login/"], [None])
        # The one request that is not https is logged with its full URL, so the log never
        # shows a bare path that looks like the https request of the same page.
        logged = [(row[0], row[2]) for row in rows if row[0].startswith("http://")]
        self.assertEqual(logged, [(down, "no credentials")])

    def test_a_plain_address_that_serves_the_page_is_visible_as_such(self):
        with Simulator(anonymous={"/ui/login/": LOGIN_PAGE}) as plain:
            down = "http://localhost:%d/ui/login/" % plain.port
            ui = {"/ui/": UI_SHELL, "/ui/login/": LOGIN_PAGE,
                  "/ui/login": Raw(307, "", "text/html", {"Location": down})}
            with Simulator(tls=(self.cert, self.key), anonymous=ui) as sim:
                ev = collect(self.trusting(sim), anonymous_probes=True)
        self.assertIs(ev["ui"]["plain"]["serves_content"], True)
        self.assertEqual(ev["ui"]["plain"]["title"], "Sign in")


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
        page = {"login_location": "http://litellm.example.com/ui/login/"}
        self.assertEqual(collector.http_downgrade("https://litellm.example.com", page),
                         ("http://litellm.example.com/ui/login/", False))
        self.assertEqual(collector.http_downgrade("http://litellm.example.com", page), (None, False))
        # LiteLLM answers /ui/login with a 307 to /ui/login/: the same bad Location, but no page does it.
        slash = {"slash_location": "http://litellm.example.com/ui/login/"}
        self.assertEqual(collector.http_downgrade("https://litellm.example.com", slash),
                         ("http://litellm.example.com/ui/login/", True))
        self.assertEqual(collector.http_downgrade("https://litellm.example.com", {"slash_location": None}),
                         (None, False))

    def test_plain_end_is_not_requested_on_another_host(self):
        client = Client("https://litellm.example.com", key=None)
        self.assertEqual(collector.plain_end(client, "http://elsewhere.example.org/ui/login/"),
                         {"url": "http://elsewhere.example.org/ui/login/", "checked": False,
                          "why": "another host (elsewhere.example.org) is not contacted"})

    def test_only_attribute_values_are_plain_references(self):
        html = ('<link href="/a.css"><script src="http://cdn.example.net/x.js"></script>'
                '<form action="http://litellm.example.com/ui/login">'
                '<a href="https://docs.example.com/help">docs</a>'
                '<a href=http://unquoted.example.com/x>u</a>'
                '<p>The prose may say http://example.com/foo without loading it.</p>')
        self.assertEqual(collector._plain_refs(html),
                         ["http://cdn.example.net/x.js", "http://litellm.example.com/ui/login",
                          "http://unquoted.example.com/x"])
        self.assertEqual(collector._plain_refs(None), [])

    def test_plain_references_are_deduplicated_and_capped(self):
        html = "".join('<img src="http://h/%d.png"><img src="http://h/%d.png">' % (i, i) for i in range(9))
        refs = collector._plain_refs(html)
        self.assertEqual(len(refs), 5)
        self.assertEqual(refs[0], "http://h/0.png")


class Hsts(HTTPS):
    def test_a_policy_sent_over_tls_is_recorded(self):
        with Simulator(tls=(self.cert, self.key),
                       headers={"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}) as sim:
            c = self.trusting(sim)
            self.assertEqual(c.get("/key/list").status, 200)
            self.assertEqual(c.hsts, "max-age=31536000; includeSubDomains")

    def test_a_policy_sent_in_clear_is_ignored(self):
        # A header on the plain address proves nothing: only the TLS answer can bind the browser.
        with Simulator(headers={"Strict-Transport-Security": "max-age=31536000"}) as sim:
            c = Client(sim.url, key=ADMIN_KEY)
            self.assertFalse(sim.url.startswith("https://"))
            self.assertEqual(c.get("/key/list").status, 200)
            self.assertIsNone(c.hsts)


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



class VersionReading(unittest.TestCase):
    def test_pre_releases_and_v_prefix_are_read_and_tags_are_not(self):
        class Fake:
            version_header = None

            def get(self, path):
                return collector.Response(404, None, "", False, None, None)

        for value, expected in (("1.107.0rc1", "1.107.0rc1"), ("v1.106.2", "v1.106.2"), ("1.106.4", "1.106.4"),
                                ("latest", None), ("main-stable", None), ("7", None)):
            got = collector._detect_version(Fake(), {"litellm_version": value})
            self.assertEqual(got["value"], expected, value)


class SanitizationDetails(unittest.TestCase):
    def test_redirect_location_strips_query_and_credentials(self):
        with Simulator(anonymous={"/ui/": Raw(302, "", "text/html",
                                              {"Location": "https://user:secret@sso.example.com/login?code=abc123"})}) as sim:
            ev = collect(client(sim))
        self.assertEqual(ev["ui"]["location"], "https://sso.example.com/login")
        self.assertNotIn("secret", repr(ev))
        self.assertNotIn("abc123", repr(ev))

    def test_callbacks_handle_callback_name_and_missing_names(self):
        data = dict(NORMAL, **{"/get/config/callbacks": {
            "callbacks": [{"callback_name": "loki"}, {}, None, "langfuse"], "alerts": []}})
        with Simulator(data) as sim:
            ev = collect(client(sim))
        self.assertEqual(ev["callbacks"]["callbacks"], ["loki", "langfuse"])

    def test_clean_model_excludes_free_text_description(self):
        cleaned = collector._clean_model({
            "model_name": "m1", "litellm_params": {"model": "openai/gpt-4o"},
            "model_info": {"unguarded": True, "description": "internal note", "restricted": True},
        })
        self.assertEqual(cleaned["model_info_flags"], {"unguarded": True})


if __name__ == "__main__":
    unittest.main()
