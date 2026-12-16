"""Command line entry point (phase 1: API only)."""

import argparse
import datetime as dt
import getpass
import json
import os
import platform
import sys
import urllib.parse
from collections import Counter

from . import SCHEMA, __version__, collector, engine, report
from .progress import Log
from .controls import internal_host, litellm_version
from .text import plural
from .privacy import pseudonymize

HERE = os.path.dirname(os.path.abspath(__file__))


def _parser():
    ap = argparse.ArgumentParser(
        prog="litellm-audit", description="Read-only audit of a LiteLLM proxy (phase 1: API).",
        epilog="The administrator key is read from LITELLM_ADMIN_KEY or asked for interactively; it is not accepted "
               "as an argument so it stays out of the shell history and the process list. Exit codes: 0 audit done; "
               "1 the score is below --fail-under or there is no grade; 2 the audit could not run (connection, "
               "credentials, redirect, invalid input or no inventory).")
    ap.add_argument("--version", action="version", version="litellm-audit %s" % __version__)
    ap.add_argument("--url", default=os.environ.get("LITELLM_URL"), help="proxy URL (or LITELLM_URL)")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--catalog", default=os.path.join(HERE, "catalog.json"))
    ap.add_argument("--output", default="audits", help="folder for the report, results and evidence")
    ap.add_argument("--compare", default=None, help="results_*.json of an earlier audit")
    ap.add_argument("--origin", choices=("internal", "external"), default=None,
                    help="where the audit runs from: 'internal' (administration network) or 'external' (Internet, "
                         "outside the VPN). Decides how the UI exposure (D2.06) is judged; without it D2.06 is not "
                         "verified. Can also be set with 'origin' in the configuration.")
    ap.add_argument("--no-anonymous-probes", action="store_true", help="do not probe proxy routes without credentials")
    ap.add_argument("--pseudonymize", action="store_true",
                    help="replace e-mail addresses with stable pseudonyms in every output file (LITELLM_AUDIT_SALT, "
                         "if set, is used as secret salt)")
    ap.add_argument("--timeout", type=int, default=20, help="seconds per request (1-600)")
    ap.add_argument("--retries", type=int, default=3, help="retries on HTTP 429/502/503/504, honoring Retry-After")
    ap.add_argument("--max-items", type=int, default=10000,
                    help="maximum keys or users to read; above it the inventory is reported as not verified")
    ap.add_argument("--max-key-info", type=int, default=500,
                    help="maximum /key/info calls when /key/list only returns hashes")
    ap.add_argument("--insecure", action="store_true",
                    help="do not verify the TLS certificate (testing only; D2.07 stays not verified)")
    ap.add_argument("--allow-http", action="store_true",
                    help="allow sending the key over plain HTTP to a host that is not internal")
    ap.add_argument("--fail-under", type=int, default=None, help="exit code 1 if the score is lower or there is no grade")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="show every request and every control as it runs (never keys, hashes or bodies)")
    ap.add_argument("--log", default=None, metavar="FILE",
                    help="also write the full log, with timestamps, to FILE (mode 0600; appended if it exists)")
    ap.add_argument("--catalog-summary", action="store_true", help="print the controls per domain and source, and exit")
    ap.add_argument("--key", default=None, help=argparse.SUPPRESS)
    return ap


def _load(ap, path, what):
    try:
        return engine.load(path)
    except OSError as e:
        ap.error("Cannot read %s (%s): %s" % (what, path, e.strerror or e))
    except ValueError as e:
        ap.error("%s is not valid JSON (%s): %s" % (what, path, e))


def _previous(ap, path):
    prev = _load(ap, path, "the earlier audit")
    if not isinstance(prev, dict) or not isinstance(prev.get("controls"), list) or any(
            not isinstance(c, dict) or "id" not in c for c in prev["controls"]):
        ap.error("The earlier audit does not have the expected format: 'controls' must be a list of objects with "
                 "'id' (%s)." % path)
    if prev.get("schema") != SCHEMA:
        ap.error("Cannot compare: %s uses schema %s and this version writes schema %d. Compare audits made with the "
                 "same schema." % (path, prev.get("schema", "(none)"), SCHEMA))
    return prev


def catalog_summary(catalog):
    sources = sorted({c["source"] for c in catalog["controls"]})
    count = Counter((c["domain"], c["source"]) for c in catalog["controls"])
    width = max(len(s) for s in sources)
    lines = ["Catalog %s: %d controls" % (catalog.get("version"), len(catalog["controls"])),
             "%-6s %s %6s" % ("", " ".join("%*s" % (width, s) for s in sources), "total")]
    for d in catalog["domains"]:
        row = [count[(d["id"], s)] for s in sources]
        lines.append("%-6s %s %6d" % (d["id"], " ".join("%*s" % (width, n or "·") for n in row), sum(row)))
    totals = [sum(count[(d["id"], s)] for d in catalog["domains"]) for s in sources]
    lines.append("%-6s %s %6d" % ("total", " ".join("%*d" % (width, n) for n in totals), sum(totals)))
    return "\n".join(lines)


AUDIT_FILES = (("evidence", "json"), ("results", "json"), ("report", "html"))


def _claim(paths):
    """Create every path exclusively; None if one is taken, leaving nothing behind."""
    handles = {}
    try:
        for name, path in paths.items():
            handles[name] = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as e:
        for name, fd in handles.items():
            os.close(fd)
            os.unlink(paths[name])  # empty, and created by this attempt
        if isinstance(e, FileExistsError):
            return None
        raise
    return handles


def _write_audit(output, stamp, texts):
    """Write the three files of a run; a stamp already used here gets _2, _3… .

    Two audits can be captured in the same second (a script walking several proxies into one
    folder, a CI matrix). Both are real, so the second is written next to the first with a
    suffix instead of failing or waiting; nothing is ever overwritten. The three names are
    claimed before anything is written, so a run never leaves a mixed set and a concurrent run
    cannot take a name this one already holds. Returns (paths, suffix) or (None, None).
    """
    for suffix in [""] + ["_%d" % n for n in range(2, 100)]:
        paths = {k: os.path.join(output, "%s_%s%s.%s" % (k, stamp, suffix, ext)) for k, ext in AUDIT_FILES}
        handles = _claim(paths)
        if handles is None:
            continue
        opened = []
        try:
            for name, fd in handles.items():
                f = os.fdopen(fd, "w", encoding="utf-8")
                opened.append(f)
                f.write(texts[name])
                f.close()
        except OSError:
            # A half-written set is not an audit: remove it rather than leave it to look like one.
            for f in opened:
                if not f.closed:
                    f.close()
            for path in paths.values():
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise
        return paths, suffix
    return None, None


def _stamp(ev):
    return report.moment(ev).strftime("%Y%m%d_%H%M%SZ")


def _personal_data_notices(ev):
    emails = sum(1 for u in ev.get("users") or [] if u.get("user_email"))
    aliases = sum(1 for k in ev.get("keys") or [] if "@" in str(k.get("key_alias") or ""))
    if not (emails or aliases):
        return []
    return ["The evidence and results contain personal data (%s, %s): handle the files as internal, or use "
            "--pseudonymize." % (plural(emails, "user e-mail address", "user e-mail addresses"),
                                 plural(aliases, "key alias that is an e-mail address", "key aliases that are e-mail addresses"))]


def _empty_inventory(ev):
    parts = [ev.get(p) for p in ("keys", "users", "teams", "models")]
    return all(p is not None for p in parts) and not any(parts)


def _print_summary(catalog, sc, ev, comparison, notices, paths, origin, pseudonymized):
    value = "no grade" if sc["score"] is None else "%s/100 (%s)" % (sc["score"], sc["grade"])
    print("\nLiteLLM audit · %s · version %s · origin %s" % (
        ev["meta"]["url"], litellm_version(ev)[0] or "?", origin or "not stated"))
    print("Score %s · coverage %s %% (%s of %s applicable controls)" % (
        value, sc["coverage"], sc["verified"], sc["applicable"]))
    if sc["cap"]:
        print("  " + sc["cap"]["message"])
    for d in catalog["domains"]:
        dd = sc["domains"][d["id"]]
        print("  %-4s %-36s %5s  (%d/%d verified, %s)%s" % (
            d["id"], d["name"], "—" if dd["score"] is None else dd["score"], dd["verified"], dd["applicable"],
            plural(dd["failures"], "failure", "failures"), " · provisional" if dd["provisional"] else ""))
    if sc["provisional"]:
        print("  Provisional score: domains with no verified control: %s." % ", ".join(sc["unverified_domains"]))
    if sc["questionnaire_domains"]:
        print("  Pending the questionnaire (not verifiable through the API; not in the coverage): %s."
              % ", ".join(sc["questionnaire_domains"]))
    if sc["states"]["not_covered"]:
        detail = ", ".join("%s %d" % (engine.SOURCE_LABELS.get(s, s), n)
                           for s, n in sorted(sc["not_covered"].items(), key=lambda x: -x[1]))
        print("  Not covered by this version: %s (%s). They count neither in the score nor in the coverage."
              % (plural(sc["states"]["not_covered"], "control", "controls"), detail))
    print("  Failures: " + (", ".join("%s %d" % (s, n) for s, n in sc["severities"].items() if n) or "none"))
    for name, text in sorted(ev["errors"].items()):
        print("  Issue %s: %s" % (name, text))
    for name, text in sorted(ev["notices"].items()):
        print("  Note %s: %s" % (name, text))
    for text in notices:
        print("  Note: %s" % text)
    if comparison:
        counts = {g: len(comparison[g]) for g in engine.COMPARISON_GROUPS}
        print("  Since the earlier audit: %s, %d found for the first time, %d fixed, %d accepted, %d no longer "
              "verifiable" % (plural(counts["new_failures"], "new failure", "new failures"), counts["first_verified"],
                              counts["fixed"], counts["accepted"], counts["no_longer_verified"]))
        for text in comparison["notices"]:
            print("  " + text)
    print("\nReport:   %s\nResults:  %s\nEvidence: %s%s\n" % (
        paths["report"], paths["results"], paths["evidence"],
        "" if pseudonymized else " (contains user e-mail addresses; handle as internal)"))


def _check_output(ap, path):
    """Refuse an output folder that cannot be written before anything is read from the proxy.

    The folder itself is not created here: a run that fails must leave nothing behind, which the
    tests hold. Only a folder that already exists is checked, and a folder created with the wrong
    owner is the case this catches, early and with a message instead of a traceback at the end.
    """
    if os.path.isdir(path) and not os.access(path, os.W_OK | os.X_OK):
        ap.error("Cannot write to the output folder %s." % path)


def main(argv=None):
    ap = _parser()
    a = ap.parse_args(argv)
    if a.key:
        ap.error("--key is not accepted: the key is read from LITELLM_ADMIN_KEY or asked for interactively (as an "
                 "argument it would stay in the shell history and the process list).")
    if not 1 <= a.timeout <= 600:
        ap.error("--timeout must be between 1 and 600 seconds (got %d)." % a.timeout)
    if a.fail_under is not None and not 0 <= a.fail_under <= 100:
        ap.error("--fail-under is a score from 0 to 100 (got %d)." % a.fail_under)
    for name in ("retries", "max_items", "max_key_info"):
        if getattr(a, name) < 0:
            ap.error("--%s cannot be negative." % name.replace("_", "-"))

    catalog = _load(ap, a.catalog, "the catalog")
    cfg = _load(ap, a.config, "the configuration")
    try:
        warnings = engine.validate_catalog(catalog)
        engine.validate_config(cfg)
    except engine.InvalidInput as e:
        ap.error(str(e))
    if a.catalog_summary:
        print(catalog_summary(catalog))
        return 0

    if not a.url:
        ap.error("Missing --url (or LITELLM_URL).")
    target = urllib.parse.urlsplit(a.url)
    if target.scheme not in ("http", "https") or not target.hostname:
        ap.error("--url must be an http:// or https:// URL (got %r)." % a.url)
    if target.username or target.password or target.query or target.fragment:
        ap.error("--url must not contain credentials, query parameters or a fragment (got %r)."
                 % collector.sanitize_url(a.url)[0])
    if target.scheme == "http" and not internal_host(target.hostname, cfg) and not a.allow_http:
        ap.error("Refusing to send the administrator key over plain HTTP to %s, which is not an internal host. Use "
                 "HTTPS, or --allow-http if you accept the risk." % target.hostname)
    _check_output(ap, a.output)
    previous = _previous(ap, a.compare) if a.compare else None
    origin = a.origin or cfg.get("origin")
    key = os.environ.get("LITELLM_ADMIN_KEY")
    if not key:
        if not sys.stdin.isatty():
            ap.error("Missing LITELLM_ADMIN_KEY.")
        key = getpass.getpass("LiteLLM administrator key: ").strip()
        if not key:
            ap.error("No key was given.")

    run_info = {
        "tool_version": __version__, "python": platform.python_version(),
        "flags": {"insecure": a.insecure, "anonymous_probes": not a.no_anonymous_probes,
                  "pseudonymize": a.pseudonymize, "timeout": a.timeout, "retries": a.retries,
                  "max_items": a.max_items, "max_key_info": a.max_key_info},
        "catalog": {"file": os.path.basename(a.catalog), "version": catalog.get("version"),
                    "sha256": engine.file_sha256(a.catalog)},
        "config": {"file": os.path.basename(a.config), "sha256": engine.file_sha256(a.config)},
    }
    try:
        log = Log(a.verbose, a.log)
    except OSError as e:
        ap.error("Cannot write the log file %s: %s" % (a.log, e.strerror or e))
    try:
        return _audit(a, catalog, cfg, warnings, previous, origin, key, run_info, log)
    finally:
        log.close()


def _audit(a, catalog, cfg, warnings, previous, origin, key, run_info, log):
    log.step("litellm-audit %s · origin %s%s" % (__version__, origin or "not stated",
                                                " (declared; the tool cannot verify where it runs from)" if origin else ""))
    client = collector.Client(a.url, key, a.timeout, a.insecure, retries=a.retries, trace=log.request)
    try:
        ev = collector.collect(client, max_items=a.max_items, max_key_info=a.max_key_info,
                               anonymous_probes=not a.no_anonymous_probes, origin=origin, progress=log.step)
    except collector.CollectionError as e:
        print(str(e), file=sys.stderr)
        return 2
    if _empty_inventory(ev):
        print("The API answered but returned no keys, users, teams or models. No score is issued: check that the "
              "URL points to the right proxy and that the key belongs to a proxy_admin.", file=sys.stderr)
        return 2
    ev["meta"]["run"] = run_info

    notices = warnings + engine.config_notices(catalog, cfg, dt.date.today())
    if not a.pseudonymize:
        notices += _personal_data_notices(ev)
    if a.pseudonymize:
        salt = os.environ.get("LITELLM_AUDIT_SALT", "")
        ev, cfg, notices = pseudonymize(ev, salt), pseudonymize(cfg, salt), pseudonymize(notices, salt)

    log.step("Evaluating %d controls%s" % (len(catalog["controls"]), "" if a.verbose else " (use -v to list each one)"))
    results, ctx = engine.evaluate(catalog, ev, cfg, on_control=log.control)
    log.step("Scoring")
    sc = engine.score(catalog, results)
    meta = {"url": ev["meta"]["url"], "origin": origin, "run": run_info}
    comparison = engine.compare(catalog, results, previous, meta) if previous else None

    previous_umask = os.umask(0o077)
    try:
        os.makedirs(a.output, exist_ok=True)
    finally:
        os.umask(previous_umask)
    stamp = _stamp(ev)
    texts = {
        "evidence": json.dumps(ev, ensure_ascii=False, indent=2, default=str),
        "results": json.dumps(
            {"schema": SCHEMA, "tool_version": __version__, "date": ev["meta"]["date"], "url": meta["url"],
             "origin": origin, "litellm_version": litellm_version(ev)[0], "run": run_info, "score": sc,
             "controls": results, "collection_errors": ev["errors"], "notices": notices},
            ensure_ascii=False, indent=2),
        "report": report.render(catalog, results, sc, ctx, cfg, ev, comparison, notices),
    }
    try:
        paths, suffix = _write_audit(a.output, stamp, texts)
    except OSError as e:
        print("Cannot write to %s: %s" % (a.output, e.strerror or e), file=sys.stderr)
        return 2
    if paths is None:
        print("No free file name for the stamp %s in %s; nothing was written." % (stamp, a.output), file=sys.stderr)
        return 2
    if suffix:
        print("Another audit already used the stamp %s in %s: this one is written with the suffix %s."
              % (stamp, a.output, suffix))
    log.step("Writing the report, results and evidence to %s" % a.output)

    _print_summary(catalog, sc, ev, comparison, notices, paths, origin, a.pseudonymize)
    # Without a grade nothing can be claimed about the instance: exit 1. Exit 2 is kept for
    # audits that did not run, which returned earlier.
    if sc["score"] is None or (a.fail_under is not None and sc["score"] < a.fail_under):
        return 1
    return 0


def run():
    """Entry point of the installed command."""
    try:
        code = main()
    except KeyboardInterrupt:
        print("\nInterrupted. The audit did not finish and no files were written.", file=sys.stderr)
        code = 130
    sys.exit(code)
