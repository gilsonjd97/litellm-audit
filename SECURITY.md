# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `litellm-audit` (for example, credential leakage, unintended mutating requests, report injection, or bypasses in security checks), please report it privately using [GitHub Security Advisories](https://github.com/gilsonjd97/litellm-audit/security/advisories/new) instead of opening a public issue.

Please include:

- A clear description of the issue and its impact.
- Minimal steps to reproduce it (without real keys, tokens, or private hostnames).
- The `litellm-audit --version` and Python version used.

## Operational Security Notes

- **Use a dedicated, short-lived `proxy_admin` key** and pass it via `LITELLM_ADMIN_KEY` or the interactive prompt (`--key` is refused on purpose).
- **Do not run `litellm-audit` in a Python environment where a compromised LiteLLM package is installed.**
- **Treat output files as sensitive:** `report_*.html`, `results_*.json` and `evidence_*.json` are created with mode `0600` in a `0700` folder, and contain user e-mail addresses, key aliases and internal host names unless `--pseudonymize` (with `LITELLM_AUDIT_SALT`) is used.
- **Compromised version advisories (`D1.01`):** review the [LiteLLM security advisories](https://docs.litellm.ai/blog/tags/security) regularly and keep `compromised_versions` / `extra_compromised_versions` up to date.
