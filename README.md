# litellm-audit · phase 1 (API only)

Security and governance audit of a LiteLLM proxy, based on what a `proxy_admin` key can list or read. It has no
dependencies beyond the Python 3.11+ standard library.

It never changes anything in the proxy: every request is a GET without a body to a read-only endpoint, and it never
calls `/health`, which in LiteLLM sends a real request to every model (it uses `/health/readiness`). The proxy may
still record the requests in its own logs, and the probes without credentials (including one with an invented key)
can show up as failed logins in a WAF or SOC: warn them before running from outside.

## Usage

```bash
pip install .                           # or `pip install -e .` for development; installs the `litellm-audit` command
export LITELLM_URL="https://litellm.example.com"
export LITELLM_ADMIN_KEY="sk-..."       # ideally a dedicated, short-lived audit key
litellm-audit --origin internal         # from a checkout without installing: python3 audit.py --origin internal
```

`--origin internal|external` states where the audit runs from. It decides how the exposure of the admin UI
(D2.06) is judged: from the internal network a responding UI is expected; from outside (Internet, no VPN) it is a
failure even if it only shows the login screen. Without an origin, D2.06 is not verified. Run the audit from both
places. It can also be set with `origin` in the configuration.

The key is only read from `LITELLM_ADMIN_KEY` or typed at the prompt; `--key` is refused with an explicit message,
because an argument stays in the shell history and the process list. Redirects are never followed (they would
forward the key to another host): if the proxy redirects, use the final URL. The key is not sent over plain HTTP to
a host that is not internal unless `--allow-http` is given.

Each run writes three files to `audits/`, with mode 0600 in a 0700 folder, and never overwrites an earlier audit.
`<stamp>` is the capture instant in UTC (`20261023_103725Z`), the same one the report shows:

- `report_<stamp>.html`: one self-contained file with no JavaScript or external resources. Score and coverage,
  four indicators, score by domain, priority actions, collection issues, who can use each model and every control
  with its evidence. Follows the system's light or dark theme and prints cleanly.
- `results_<stamp>.json`: the state of every control and the run metadata; used for comparisons.
- `evidence_<stamp>.json`: what was read from the API, sanitized (no tokens or keys) and without derived data. It
  contains user e-mail addresses unless `--pseudonymize` is used: handle it as internal.

Compare with an earlier audit:

```bash
litellm-audit --compare audits/results_20261022_110000Z.json
```

The comparison separates new failures, failures found for the first time, fixes, accepted risks and controls that
can no longer be verified. It warns when the earlier audit is of another instance, ran with another catalog,
configuration or options, or from another origin; controls that depend on the origin are then listed as other
changes, never as fixes.

| Option | Effect |
|---|---|
| `--origin internal\|external` | Vantage point of the audit (see above) |
| `--compare FILE` | Compare with an earlier `results_*.json` of the same schema |
| `--fail-under N` | Exit code 1 if the score is below N or there is no grade |
| `--pseudonymize` | Replace e-mail addresses with stable pseudonyms (`anon-…`) in every output file. With `LITELLM_AUDIT_SALT` set they cannot be reversed by hashing known addresses; keep the same salt to compare audits |
| `--no-anonymous-probes` | Do not probe proxy routes without credentials |
| `--max-items N` | Maximum keys or users to read (10000). Above it the inventory is reported as not verified instead of being cut |
| `--max-key-info N` | Maximum `/key/info` calls when `/key/list` only returns hashes (500) |
| `--retries N` | Retries on HTTP 429/502/503/504, honoring `Retry-After` (3) |
| `--timeout S` | Seconds per request, 1–600 (20) |
| `--insecure` | Do not verify the certificate (testing only). Recorded in the results and shown in the report; D2.07 stays not verified |
| `-v`, `--verbose` | Show every request (path, page, which credentials, status, time, size) and every control as it runs. Never keys, key hashes or response bodies |
| `--log FILE` | Also write the full log, with timestamps, to FILE (mode 0600, appended if it exists) |
| `--allow-http` | Allow sending the key over plain HTTP to a host that is not internal |
| `--catalog FILE`, `--config FILE` | Use another catalog or configuration than the ones shipped in `litellm_audit/` |
| `--catalog-summary` | Print the controls per domain and source, computed from the catalog, and exit |

Exit codes: **0** audit done with a grade; **1** the score is below `--fail-under`, or there is no grade (nothing
can be claimed about the instance); **2** the audit could not run: connection refused, key without permissions,
redirect, invalid input, or an API without inventory. The difference matters in CI: a 2 is an environment
problem, not a failing grade.

**Do not run it with the Python of an environment where a compromised LiteLLM version is installed.**

## Files

| File | What it is | Edit it? |
|---|---|---|
| `litellm_audit/catalog.json` | The 88 controls (48 checked through the API): domain, source, severity by context, texts and weights; points per severity, score caps and compromised versions | Yes, or pass another one with `--catalog` |
| `litellm_audit/config.json` | Settings: edition, origin, detection words, internal network, thresholds, optional lists and exceptions. No model data | Yes, or pass another one with `--config` |
| `litellm_audit/collector.py` | Reads the API and sanitizes the evidence | No |
| `litellm_audit/controls.py` | Logic of every control whose source is the API | Only to add controls |
| `litellm_audit/engine.py` | Validation, states, score, coverage and comparison | No |
| `litellm_audit/report.py` | HTML report | No |
| `litellm_audit/cli.py`, `audit.py` | Command line | No |
| `tests/` | Test suite and simulated LiteLLM | When adding controls |
| `tools/verify_p7.py` | One-off, read-only diagnostic for what needs a real LiteLLM ([guide](tools/VERIFY_P7.md)) | No; delete it once P7 is closed |
| `REVIEW.md` | What was reviewed, the decisions taken and what is still open | — |

`--catalog-summary` prints the control counts from the catalog; a test checks that the figures in this table match it.

The catalog and the configuration are **validated at start-up**. Every control needs an existing domain, a known
source and a severity that resolves in both contexts (local and external); every control with source `api` needs
its check in `controls.py`, so renumbering a control stops the audit instead of silently dropping it. If something
cannot be scored, the audit stops with the list of problems before sending any request.

## Where the model information comes from

Only from the API, on every run (`/model/info`):

- **Which models exist** and their technical settings: alias, underlying model, type, `api_base`, limits, timeout,
  cost and access groups. `api_base` is stored without user, password or query string.
- **Local or external**: from the `api_base` host: private IPs, `localhost`, the suffixes `.local`, `.internal`,
  `.svc`, `.cluster.local`, `.lan` and those in `internal_domains`. A bare host name (e.g. `vllm`) counts as internal
  unless `bare_hostnames_are_internal` is false. Several severities depend on it.
- **Experimental or without guardrails**: from a `model_info` field (`experimental: true`, `unguarded: true` — the
  older `sin_guardrails: true` is also accepted — or those words in `tags`) or from whole words in the alias or the
  underlying model (`exp`, `preview`, `uncensored`…; configurable). Generic words such as `test`, `beta` or `alpha`
  are not included by default because they cause false positives.
- **Context**: from `max_input_tokens`. If missing, the long-context control is not verified.

What the API cannot know, such as which models are approved, goes in optional lists of the configuration, empty by
default. `approved_models` matches whole names or shell wildcards (`qwen3-*`), never substrings.

A personal key without a model list is limited to its user's models (`user_models_limit_keys`). This was confirmed
against a real LiteLLM: a request to a model outside the user's list returns 403 `user_model_access_denied`.
Repeat that check by hand after upgrading LiteLLM.

## Control states

- **Pass / Fail**: verified through the API. Failures subtract points by severity.
- **Accepted risk**: fails, but has an active exception. Does not subtract.
- **Not verified**: the tool tried and could not conclude (ambiguous answer, missing field, incomplete read).
  Lowers the coverage.
- **Not covered by this version**: needs a source this version does not query (configuration, host, PyPI, scanner,
  questionnaire, phase 2…). Counts neither in the score nor in the coverage, and is not a failure. Each one carries
  `not_covered_reason`.
- **Not applicable**: Enterprise feature or another context that does not apply.
- **Out of scope**: depends on the deployment.

### Read and empty is not the same as unread

A block (keys, users, teams, models, guardrails, callbacks) only counts as read when the answer is HTTP 200 with
complete JSON of the expected shape. A redirect, an HTML page answering 200, a truncated body, a pagination that
cannot be completed or the `--max-items` limit leave the block as a collection issue: its controls are not verified
and the report lists it under «Collection issues». Without `total_pages`, pagination continues until an empty page
and stops with an error if the API ignores the page parameter. If the very first authenticated request does not
answer JSON (for example, an authentication gateway in front of the proxy), the audit stops with code 2.

Probes without credentials only count a route as open when it answers 200 **with its own content** (a JSON
listing, an OpenAPI document, Prometheus metrics…). A 200 with a gateway's login page, a redirect, a 5xx or a 429
leave the control not verified; only 400, 401, 403, 404 or 405 count as closed.

If the audit uses HTTPS and the UI redirects to `http://` (typically a reverse proxy that does not send
`X-Forwarded-Proto: https`), D2.07 fails even with a valid certificate.

## Score and coverage

Every number below lives in the `scoring` block of the catalog.

- The score of a domain is 100 minus the points of its failures, capped per severity. The total is the weighted
  mean of the domains with something verified.
- A failing control with `global_cap` caps the total (D1.01, compromised version: 19). Any critical failure caps it
  at 49. Coverage below 50 % caps it at 74 (grade C).
- Coverage below 25 % means **no grade**. If the API answers without keys, users, teams or models, no report is
  written.
- If a domain with applicable controls has nothing verified because of a collection issue, the score is marked
  provisional. A domain that only has questionnaire items is listed as «pending the questionnaire» instead: that is
  the auditor's work, not a failure of the tool. A domain with less than 50 % of its controls verified is marked
  provisional even if it has a score.

## Exceptions (accepted risks)

```json
"exceptions": {
  "D5.12": {"reason": "The context is already limited in the inference server",
            "owner": "platform-team", "granted": "2026-10-01", "expires": "2027-04-01"}
}
```

`reason`, `owner` and `expires` are required. An incomplete or expired exception is not applied and the failure
counts again; the console and the report warn about it, and about exceptions expiring within 30 days.

## Compromised versions

D1.01 compares the LiteLLM version with `compromised_versions.advisories` in the catalog plus
`extra_compromised_versions` in the configuration. Each advisory is an exact `version` or a `from`/`to` range (both
included), with `reason` and `source`. The shipped advisories have no `source` yet: fill in the link to the official
advisory and review the list (date in `updated`) before each audit. The version is read from `/health/readiness`,
from `/openapi.json` or from the `x-litellm-version` header; if none exposes it, D1.01 is not verified.

## File contract

`results_*.json` and `evidence_*.json` carry `"schema": 2`. Any incompatible change (a new required field, a type
or name change) bumps it, and `--compare` refuses files of another schema. `results_*.json` also records the tool
version, the origin and `run`: options, catalog version and sha256, and configuration sha256. The tool version lives
only in `litellm_audit/__init__.py`.

## What the audit prints while it runs

Without `-v` it prints one line per step (connecting, probing routes without credentials, checking the TLS
certificate with its outcome, reading keys, users, teams, models, guardrails and callbacks with their counts or
the reason they could not be read, evaluating, scoring, writing). With `-v` it adds one line per request and one
per control, so a stall always shows where it is:

```
  · Probing routes without credentials
      GET /key/list [no credentials] → 401 · 12 ms · 17 bytes
  · Evaluating 88 controls
      [18/88] D3.01  fail/high   Keys have an expiry date
           ↳ Active keys without expiry: 51 of 51 (100 %).
```

The declared `--origin` is echoed at the start: the tool cannot check where it runs from, so make sure it is true.

## Tests

```bash
python3 tests/run_tests.py                  # numbered progress: [12/156] test_name ... ok
python3 tests/run_tests.py --log tests.log  # the same, also written to a file
python3 tests/run_tests.py -k collector     # only tests whose name contains «collector»
python3 -m unittest discover -s tests       # or: python3 -m pytest
```

`tests/simulator.py` is a local HTTP server that imitates LiteLLM, including the read failures the collector must
catch. `tests/test_controls.py` has, for every API control, a healthy case that passes, a mutation that fails and a
no-data case that can never pass or fail; a test refuses new controls without those cases. `tests/test_report.py`
checks the report's structure and the WCAG AA contrast of every color pair in both themes. `tests/test_read_only.py`
records every request the audit and the P7 diagnostic send, whatever the HTTP method, and fails on anything that is
not a GET without a body to a read-only endpoint. The test suite never contacts a real proxy. The command line tests
run the real command as a subprocess; with `LITELLM_AUDIT_CMD=/path/to/litellm-audit` they test an installed copy.

## Known limitations

- Tested against the simulator and partially against a real LiteLLM (see [REVIEW.md](REVIEW.md)). Some fields
  (`created_by`, `last_active`, `allowed_routes`, `mode`, `total_pages`) depend on the LiteLLM version; when missing,
  the control is not verified instead of inventing a result.
- «Who can use each model» follows LiteLLM's documented rules (intersection of key and team; empty list = every
  model).
- D5.03 accepts rpm **or** tpm per deployment. D7.01 only sees that callbacks exist, not that the destination
  receives the logs. D3.02 treats `max_budget: 0` as a budget (in LiteLLM it blocks all spend). D4.01 is not
  verified when `/user/list` shows no `proxy_admin` (the proxy is managed with the master key).
- A context limit enforced by the inference server is not visible through the API: record it as an exception.
- Against a production proxy the audit sends a few dozen requests, plus one per key if the version only lists
  hashes (with a pause and the `--max-key-info` limit).

## Periodic use

A weekly run with `--fail-under` and `--compare` against the previous results is enough to watch an instance: exit
code 1 says the score dropped below the threshold and the comparison says which controls changed. Keep the
`results_*.json` files for a defined period (for example 90 days) to rebuild the trend without keeping evidence with
personal data longer than needed.
