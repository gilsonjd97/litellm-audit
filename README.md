# litellm-audit

Read-only security and governance audit for a [LiteLLM](https://github.com/BerriAI/litellm) proxy.

Connects with a `proxy_admin` key, reads the admin API (keys, users, teams, models, guardrails, callbacks, health and version), runs optional unauthenticated route probes, and generates a scored HTML report, machine-readable results and sanitized evidence.

- **Read-only:** `GET` requests without a body only; never modifies the proxy and never calls `/health`.
- **No dependencies:** Python 3.11+ standard library only.
- **Self-contained output:** offline HTML report (no JS, no external resources) plus `results_<stamp>.json` and sanitized `evidence_<stamp>.json` (mode `0600` in a `0700` folder).
- **Honest coverage:** catalog of 88 controls (48 checked through the API). Incomplete reads are marked *not verified* and lower coverage rather than passing.

## Quick start

Requires Python 3.11+ and a dedicated, short-lived `proxy_admin` key (do not run it in an environment with a compromised LiteLLM package installed).

```bash
# Install
python3 -m venv .venv && . .venv/bin/activate
pip install .

# Or run directly from a checkout: python3 audit.py --help
```

```bash
export LITELLM_URL="https://litellm.example.com"
export LITELLM_ADMIN_KEY="sk-..."   # optional; prompted if unset (--key is refused)

litellm-audit --origin internal --output ~/litellm-audits
litellm-audit --origin external --output ~/litellm-audits
litellm-audit --origin internal --compare ~/litellm-audits/results_<stamp>.json
```

## What it checks

| Domain | Weight | API checks |
|---|---:|---|
| D1 · Supply chain and integrity | 0.15 | Running version against known compromised releases |
| D2 · Authentication and exposure | 0.20 | Anonymous route blocks, docs/`/metrics` exposure, admin UI origin, TLS and `http://` redirects |
| D3 · API key governance | 0.20 | Expiry, budgets, TPM/parallel limits, owner/alias, stale/unused keys, wildcards, admin keys |
| D4 · Identity, roles and teams | 0.10 | Admin count, read-only roles, teamless users, team budgets/limits/models, empty teams |
| D5 · Models and providers | 0.15 | Redacted backend keys, TLS to external backends, limits/timeouts, experimental/unguarded/long-context access |
| D6 · Content protection | 0.05 | PII/secrets and prompt-injection guardrails, `default_on` |
| D7 · Observability and response | 0.05 | External log destination (`log_callbacks` + built-in integrations), alerting |
| D8 · Infrastructure and runtime | 0.03 | Out of scope (deployment) |
| D9 · Data and database | 0.03 | Database connectivity |
| D10 · Process and organization | 0.04 | Questionnaire only |

The report also computes **effective model access** per deployment (intersecting key, team and user lists). Run `litellm-audit --catalog-summary` for exact control counts.

## Common options

Run `litellm-audit --help` for the full list.

| Option | Effect |
|---|---|
| `--url URL` | Proxy URL (or `LITELLM_URL`) |
| `--origin internal\|external` | Vantage point used to evaluate admin UI exposure (`D2.06`) |
| `--output DIR` | Output directory (default `audits`, never overwrites prior runs) |
| `--compare FILE` | Diff against an earlier `results_*.json` of the same schema |
| `--fail-under N` | Exit `1` if score `< N` or ungraded |
| `--pseudonymize` | Replace e-mails with stable pseudonyms (salted with `LITELLM_AUDIT_SALT`) |
| `--no-anonymous-probes` | Skip unauthenticated route checks |
| `--config FILE`, `--catalog FILE` | Custom configuration or control catalog |
| `-v`, `--verbose` / `--log FILE` | Detailed step/request output (never logs keys or response bodies) |

**Exit codes:** `0` passed (and `≥ --fail-under`) · `1` below `--fail-under` or no grade · `2` connection, auth or input error (nothing written) · `130` interrupted.

## Scoring and configuration

- **Score & grades:** each domain starts at 100 and subtracts points per failure (`critical` 40, `high` 20, `medium` 10, `low` 4, capped per severity); total is the weighted mean across verified domains. Grades: `A ≥ 90`, `B ≥ 75`, `C ≥ 60`, `D ≥ 40`, `F < 40`.
- **Caps:** compromised version caps at `19`; any critical failure at `49`; coverage `< 50 %` at `74` (C); coverage `< 25 %` produces no grade.
- **Configuration:** copy [litellm_audit/config.json](litellm_audit/config.json) and pass `--config`. Key settings: `edition`, `origin`, `internal_domains`, `approved_models`, `experimental_teams`, `unguarded_users`, `long_context_teams`, `log_callbacks` (custom handlers that ship logs externally; unlisted custom handlers leave `D7.01` *not verified*, while non-logging callbacks such as `prometheus` fail it), `extra_compromised_versions`, thresholds, and `exceptions` (require `reason`, `owner` and `expires`).
- **Compromised versions (`D1.01`):** compares the reported version (PEP 440) against `compromised_versions` in [litellm_audit/catalog.json](litellm_audit/catalog.json) plus `extra_compromised_versions` (every entry requires `reason` and an `https://` `source`). Review the [LiteLLM security advisories](https://docs.litellm.ai/blog/tags/security) regularly; stale lists trigger a warning.
- **Privacy:** outputs include user e-mails, key aliases and internal host names unless `--pseudonymize` is used. Keep `audits/` outside version control.

## Development

```bash
pip install -e ".[dev]"
python3 tests/run_tests.py      # or: python3 -m pytest
ruff check .
```

Tests run against a local simulated proxy (`tests/simulator.py`) and enforce read-only `GET` behavior (`tests/test_read_only.py`), control coverage (`tests/test_controls.py`) and report accessibility (`tests/test_report.py`).

## License

MIT. See [LICENSE](LICENSE).
