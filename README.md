# litellm-audit

Read-only security and governance audit of a [LiteLLM](https://github.com/BerriAI/litellm) proxy.

`litellm-audit` connects to a LiteLLM proxy with an administrator key, reads what the admin API exposes (keys,
users, teams, models, guardrails, callbacks, health and version) and probes a few routes without credentials. It
then evaluates a catalog of controls and writes a scored HTML report, a machine-readable results file and the
sanitized evidence behind every finding.

It is meant for security and platform teams who run LiteLLM as an internal AI gateway and want a repeatable answer
to questions such as: *who can reach each model?*, *which keys never expire?*, *is the admin UI published on the
Internet?*, *is the running version a known compromised release?*

- **Read-only.** Every request is a `GET` without a body to a read-only endpoint. Nothing is created, changed or
  deleted in the proxy, and `/health` (which calls every model) is never used.
- **No dependencies.** Python 3.11+ standard library only.
- **Self-contained output.** One HTML file with no JavaScript and no external resources, plus two JSON files.
- **Honest about what it could not see.** Anything that could not be read in full is reported as *not verified*
  and lowers the coverage; it never counts as a pass.

> **Phase 1 (API only).** The catalog has 88 controls (48 checked through the API). The rest need sources this
> version does not query (configuration files, the host, PyPI, a scanner, the database, a questionnaire); they are
> listed in the report as *not covered* and do not count in the score or the coverage.

## Contents

- [What it checks](#what-it-checks)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Options](#options)
- [Output](#output)
- [Exit codes](#exit-codes)
- [How the score works](#how-the-score-works)
- [Configuration](#configuration)
- [Security and privacy](#security-and-privacy)
- [Development](#development)
- [Known limitations](#known-limitations)
- [License](#license)

## What it checks

| Domain | Weight | Examples of controls checked through the API |
|---|---|---|
| D1 · Supply chain and integrity | 0.15 | The running version is not a known compromised release |
| D2 · Authentication and exposure | 0.20 | Management and model routes reject anonymous requests, docs and `/metrics` are not public, the admin UI is not published on the Internet, TLS is valid and the UI never sends browsers to `http://` |
| D3 · API key governance | 0.20 | Expiry, budgets, TPM and parallel limits, owner and alias, unused and old keys, wildcard access, administrator keys |
| D4 · Identity, roles and teams | 0.10 | Number of administrators, read-only roles, users without team, team budgets, limits and model lists, empty teams |
| D5 · Models and providers | 0.15 | Backend keys not returned in clear, no external backends over HTTP, deployment limits and timeouts, access to experimental, unguarded and long-context models |
| D6 · Content protection | 0.05 | PII / secrets and prompt-injection guardrails, guardrails on by default |
| D7 · Observability and response | 0.05 | External log destination, alerting |
| D8 · Infrastructure and runtime | 0.03 | Out of scope in phase 1 (deployment) |
| D9 · Data and database | 0.03 | The database is connected |
| D10 · Process and organization | 0.04 | Questionnaire only |

`litellm-audit --catalog-summary` prints the exact number of controls per domain and source.

The report also answers **who can use each model**: for every deployment, how many teams and active keys reach it,
and whether each key reaches it because it was granted explicitly or through a wildcard ("all models, present and
future"). The calculation follows LiteLLM's rules: key and team lists intersect, an empty list means every model,
and a personal key without its own list is limited to its user's models.

## Requirements

- Python 3.11 or later.
- Network access to the proxy URL.
- A LiteLLM key with the `proxy_admin` role. Ideally a dedicated key for auditing, with a short expiry.

## Installation

```bash
git clone <repository-url> litellm-audit
cd litellm-audit
python3 -m venv .venv
. .venv/bin/activate            # fish: source .venv/bin/activate.fish
pip install .                   # installs the `litellm-audit` command
```

For development, install it in editable mode with the dev tools:

```bash
pip install -e ".[dev]"         # adds pytest and ruff
```

It can also run from a checkout without installing anything:

```bash
python3 audit.py --help
```

**Do not install or run it with the Python of an environment where a compromised LiteLLM version is installed.**

## Quick start

```bash
export LITELLM_URL="https://litellm.example.com"
export LITELLM_ADMIN_KEY="sk-..."     # if unset, the key is asked for at the prompt
litellm-audit --origin internal --output ~/litellm-audits
```

The console shows each step and ends with a summary:

```
LiteLLM audit · https://litellm.example.com · version 1.106.4 · origin internal
Score 49/100 (D) · coverage 95 % (42 of 44 applicable controls)
  Score capped at 49 because there is at least one critical failure (D5.11).
  D1   Supply chain and integrity             100  (1/1 verified, 0 failures)
  D2   Authentication and exposure             80  (6/7 verified, 2 failures)
  ...
Report:   /home/user/litellm-audits/report_20261026_091142Z.html
```

Open the HTML report in a browser. Run the audit from both vantage points to judge the exposure of the admin UI:

```bash
litellm-audit --origin internal    # from the administration network
litellm-audit --origin external    # from outside: Internet, no VPN
```

Compare with an earlier run to see what changed:

```bash
litellm-audit --origin internal --compare ~/litellm-audits/results_20261019_090000Z.json
```

## Options

| Option | Effect |
|---|---|
| `--url URL` | Proxy URL (or `LITELLM_URL`) |
| `--origin internal\|external` | Where the audit runs from. Decides how the admin UI exposure (D2.06) is judged; without it D2.06 is not verified. Can also be set with `origin` in the configuration |
| `--output DIR` | Folder for the report, results and evidence (default `audits`) |
| `--compare FILE` | Compare with an earlier `results_*.json` of the same schema |
| `--fail-under N` | Exit code 1 if the score is below N or there is no grade |
| `--pseudonymize` | Replace e-mail addresses with stable pseudonyms (`anon-…`) in every output file. With `LITELLM_AUDIT_SALT` set they cannot be reversed; keep the same salt to compare audits |
| `--no-anonymous-probes` | Do not probe proxy routes without credentials |
| `--max-items N` | Maximum keys or users to read (10000). Above it the inventory is reported as not verified instead of being cut |
| `--max-key-info N` | Maximum `/key/info` calls when `/key/list` only returns hashes (500) |
| `--retries N` | Retries on HTTP 429/502/503/504, honoring `Retry-After` (3) |
| `--timeout S` | Seconds per request, 1–600 (20) |
| `--insecure` | Do not verify the TLS certificate (testing only; D2.07 is then not verified) |
| `--allow-http` | Allow sending the key over plain HTTP to a host that is not internal |
| `--catalog FILE`, `--config FILE` | Use another catalog or configuration than the ones shipped in `litellm_audit/` |
| `-v`, `--verbose` | Show every request and every control as it runs (never keys, key hashes or response bodies) |
| `--log FILE` | Also write the full log, with timestamps, to FILE (mode 0600, appended) |
| `--catalog-summary` | Print the controls per domain and source, and exit |
| `--version` | Print the tool version |

The key is only read from `LITELLM_ADMIN_KEY` or typed at the prompt. `--key` is refused on purpose: an argument
stays in the shell history and the process list.

## Output

Each run writes three files, with mode 0600 in a 0700 folder. `<stamp>` is the capture instant in UTC
(`20261026_091142Z`). An earlier audit is never overwritten: a second run in the same second gets the suffix `_2`.

| File | Content |
|---|---|
| `report_<stamp>.html` | Score and grade, coverage, severity mix, score by domain, priority actions, collection issues, changes since the earlier audit, who can use each model, every control with its evidence and recommendation, what this version does not cover, and the inventory. Light and dark themes; prints in light |
| `results_<stamp>.json` | State of every control, the score and the run metadata (tool version, options, catalog and configuration hashes, origin). Used by `--compare` |
| `evidence_<stamp>.json` | What was read from the API, sanitized: no tokens, no provider keys, `api_base` without credentials or query string. Contains user e-mail addresses unless `--pseudonymize` is used |

Every control ends in one of these states:

| State | Meaning | Score | Coverage |
|---|---|---|---|
| Pass / Fail | Verified through the API | Failures subtract by severity | Counted |
| Accepted risk | Fails, but has an active exception | Does not subtract | Counted |
| Not verified | Tried and could not conclude (ambiguous answer, missing field, incomplete read) | — | Lowers it |
| Not covered | Needs a source this version does not query | — | Excluded |
| Not applicable / Out of scope | Enterprise feature, or depends on the deployment | — | Excluded |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Audit done, with a grade (and at or above `--fail-under`, if given) |
| 1 | Audit done, but the score is below `--fail-under`, or there is no grade |
| 2 | The audit could not run: connection refused, key without permissions, redirect, invalid input, or an API without inventory. Nothing is written |
| 130 | Interrupted with Ctrl+C. Nothing is written |

A weekly scheduled run with `--fail-under` and `--compare` against the previous results is enough to watch an
instance: code 1 says the score dropped, and the comparison says which controls changed.

## How the score works

All the numbers live in the `scoring` block of `litellm_audit/catalog.json`.

- **Domain score:** 100 minus the points of its failures (critical 40, high 20, medium 10, low 4), capped per
  severity. A domain with less than 50 % of its controls verified is marked provisional.
- **Total:** the weighted mean of the domains with something verified.
- **Caps:** a running compromised version caps the total at 19; any critical failure at 49; coverage below 50 % at
  74 (grade C).
- **No grade** below 25 % coverage. If the API answers without keys, users, teams or models, no report is written.
- **Grades:** A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below.

Probes without credentials only count a route as open when it answers 200 **with its own content** (a JSON listing,
an OpenAPI document, Prometheus metrics). A gateway login page, a redirect, a 5xx or a 429 leave the control not
verified; only 400, 401, 403, 404 or 405 count as closed. A block of data (keys, users, teams, models, guardrails,
callbacks) only counts as read when it was read in full: an incomplete inventory is never reported as an empty one.

## Configuration

`litellm_audit/config.json` holds the settings of an installation. Copy it, edit it and pass it with `--config`:

| Setting | Purpose |
|---|---|
| `edition` | `oss` or `enterprise` |
| `origin` | Default for `--origin` |
| `internal_domains`, `bare_hostnames_are_internal` | Which backend hosts count as internal (private IPs, `localhost` and `.local`, `.internal`, `.svc`, `.cluster.local`, `.lan` always do) |
| `experimental_words`, `unguarded_words` | Words in a model alias or underlying model that mark it as experimental or without guardrails (a `model_info` field `experimental: true` / `unguarded: true`, or those words in `tags`, also work) |
| `experimental_prefix` | Prefix that experimental model aliases must carry (D5.09) |
| `approved_models`, `experimental_teams`, `unguarded_users`, `long_context_teams` | Lists the API cannot know. `approved_models` accepts exact names or shell wildcards (`qwen3-*`) |
| `max_admins`, `max_keys_per_admin`, `unused_days`, `rotation_days`, `unguarded_key_max_days`, `cert_warning_days`, `long_context_threshold` | Thresholds |
| `team_name_pattern` | Regular expression team aliases must follow |
| `user_models_limit_keys` | A personal key without a model list is limited to its user's models (true; confirmed against a real LiteLLM) |
| `extra_compromised_versions` | Advisories added to the catalog list (same format; `reason` and an `https://` `source` are required) |
| `compromised_list_max_age_days` | Warn when the catalog list of compromised versions has not been reviewed for longer (30) |
| `exceptions` | Accepted risks (below) |

The catalog and the configuration are validated at start-up: if something cannot be scored, the audit stops with
the list of problems before sending any request.

**Accepted risks.** An exception needs a reason, an owner and an expiry date. An incomplete or expired exception is
not applied, and the console and report warn about exceptions expiring within 30 days:

```json
"exceptions": {
  "D5.12": {"reason": "The context is already limited in the inference server",
            "owner": "platform-team", "granted": "2026-10-01", "expires": "2027-04-01"}
}
```

**Compromised versions.** D1.01 compares the running LiteLLM version with `compromised_versions.advisories` in the
catalog plus `extra_compromised_versions`. A match caps the score at 19 and reports the host as compromised, so:

- Every advisory needs a `reason` and a `source` with the `https://` link of the advisory that confirms it, and the
  list needs the date it was last reviewed (`updated`). An unsourced entry stops the audit at start-up.
- Versions are compared as in PEP 440: `1.107.0rc1`, `1.107.0.dev3` and `1.107.0.post1` are different releases
  from `1.107.0` and never match an advisory for it; a `from`/`to` range includes both ends.
- A version string that cannot be compared (for example a Docker tag such as `main-stable`) leaves D1.01 not
  verified, never passed.
- When the list is older than `compromised_list_max_age_days`, the console, the report and D1.01 itself say so.

The shipped list (reviewed 2026-10-26):

| Version | Incident | Source |
|---|---|---|
| 1.82.7, 1.82.8 | Malicious PyPI releases, March 24, 2026 | [GHSA-5mg7-485q-xm76](https://github.com/advisories/GHSA-5mg7-485q-xm76) |
| 1.107.0 | Malicious release on PyPI and on the Docker Hub / GHCR tags `v1.107.0`, `latest`, `main-latest`, `main-stable`, October 21, 2026 | [LiteLLM security incident](https://docs.litellm.ai/blog/security-incident-oct-21-2026) |

Review the [LiteLLM security advisories](https://docs.litellm.ai/blog/tags/security) and update the list before
each audit. The version is read from `/health/readiness`, `/openapi.json` or the `x-litellm-version` header; if
none exposes it, D1.01 is not verified. If `/openapi.json` is the only source, block it for anonymous users rather
than disabling it, so the audit can still read the version.

## Security and privacy

- **The key.** Use a dedicated, short-lived `proxy_admin` key. It is never written to the console, the log or the
  output files, never sent over plain HTTP to a non-internal host (unless `--allow-http`), and never forwarded on a
  redirect: redirects are not followed.
- **Footprint.** The audit sends a few dozen `GET` requests, plus one per key if the LiteLLM version only lists key
  hashes. The probes without credentials (including one with an invented key) can appear as failed logins in a WAF
  or SOC: warn them before running from outside, or use `--no-anonymous-probes`.
- **One plain-HTTP request.** If the UI redirects a browser to `http://`, the audit requests that address once,
  without credentials and only on the audited host, to report what a browser would get.
- **Output files** contain user e-mail addresses, key aliases and internal host names. Keep them outside the
  repository (`--output`), treat them as internal, and use `--pseudonymize` before sharing a report. `audits/` is
  in `.gitignore`.

## Development

```
litellm_audit/
  cli.py          command line
  collector.py    reads the API and sanitizes the evidence
  controls.py     one function per API control
  engine.py       validation, states, score, coverage and comparison
  report.py       HTML report
  privacy.py      e-mail pseudonymization
  catalog.json    the controls, their severities, texts and the scoring rules
  config.json     default settings
tests/            test suite and a simulated LiteLLM proxy
audit.py          runs the CLI from a checkout
```

Run the tests (they never contact a real proxy):

```bash
python3 tests/run_tests.py                  # numbered progress
python3 tests/run_tests.py -k collector     # only tests whose name contains «collector»
python3 -m pytest                           # also works
ruff check .
```

`tests/simulator.py` is a local HTTP server that imitates LiteLLM, including the failures the collector must catch.
Every API control has a passing case, a failing mutation and a no-data case, and a test refuses new controls without
them. `tests/test_read_only.py` fails if the audit ever sends anything other than a `GET` without a body to a
read-only endpoint. `tests/test_report.py` checks the report structure and the WCAG AA contrast of every color pair.
With `LITELLM_AUDIT_CMD=/path/to/litellm-audit`, the command line tests run an installed copy.

**Adding a control:** add it to `catalog.json` (id, domain, source, severity, texts), write its check in
`controls.py` with `@control("Dx.yy")`, and add its cases to `tests/test_controls.py`. The version lives only in
`litellm_audit/__init__.py`. `results_*.json` and `evidence_*.json` carry `"schema": 2`; bump it on any
incompatible change, since `--compare` refuses files of another schema.

## Known limitations

- Tested against the simulator and partially against a real LiteLLM (1.106.x). Some fields (`created_by`,
  `last_active`, `allowed_routes`, `mode`, `total_pages`) depend on the LiteLLM version; when missing, the control
  is not verified instead of guessing.
- The tool cannot check where it runs from: `--origin` is declared, so make sure it is true.
- D5.03 and D5.14 rely on `rpm`, `tpm` and `timeout` being returned by `/model/info`; some versions do not return
  them even when they are configured.
- D1.01 checks the version the proxy reports, not the integrity of what runs. A container pulled by a moving tag
  (`latest`, `main-stable`) during an incident reports the compromised version and is caught; a tampered build that
  reports a clean version is not. Pin images by digest and verify them outside this tool.
- D7.01 sees that callbacks exist, not that the destination receives the logs.
- A context limit enforced by the inference server is not visible through the API: record it as an exception.

## License

Proprietary. See `pyproject.toml`.
