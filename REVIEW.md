# Review status

Outcome of the reviews of litellm-audit: what was fixed, the decisions behind the less obvious behaviors, what
was validated against a real LiteLLM and what is still open. Version 2.0 translated the project to English, moved
the modules into the `litellm_audit` package and changed the file schema to 2, so results written by 1.x cannot be
compared with 2.x results.

## Fixed

**Reading the API.** A block is only used when it was read in full: redirects are not followed (they would forward
the key), and an HTML page answering 200, a truncated body, an unexpected shape, a failed later page, an ignored
`page` parameter or more items than `--max-items` all leave the block as a collection issue instead of an empty or
partial inventory. Pagination without `total_pages` continues until an empty page. Partial `/key/info` failures and
listings above `--max-key-info` are issues too. 429/502/503/504 are retried, honoring `Retry-After`. If the first
authenticated answer is not JSON (an authentication gateway in front of the proxy), the audit stops with code 2.

**Exposure probes.** Only 400/401/403/404/405 count as a closed route; a 200 only counts as open when it carries the
route's own content (listing, OpenAPI document, Swagger or ReDoc page, Prometheus metrics). A gateway's login page,
a 3xx, a 5xx, a 429 or no answer leave the control not verified. `/metrics` is read once; metrics that are not
LiteLLM's still fail D2.05. The admin UI is judged by `--origin`. An HTTPS audit whose UI redirects to `http://`
fails D2.07 even with `--insecure` or behind an outbound proxy.

**Scoring.** The catalog is validated at start-up (domains, sources, severities in both contexts, implemented API
controls, scoring block, advisories) and the configuration too. Points, per-domain caps, the critical cap, the
coverage thresholds and D1.01's cap of 19 (`global_cap`) live in the catalog. Coverage below 25 % gives no grade;
below 50 % caps the score at 74. «Not covered» controls stay out of the coverage. Questionnaire-only domains do not
make the score provisional.

**Controls.** `approved_models` matches whole names or wildcards (`gpt-4` no longer approves `gpt-4o`). D4.01 with no
`proxy_admin` user is not verified. D3.08 does not treat an unknown spend as zero. Compromised versions come from the
catalog, accept ranges and can be extended in the configuration. Evaluation no longer adds derived fields to the
evidence. A personal key without models is limited to its user's models.

**Exceptions and comparison.** Exceptions need `reason`, `owner` and `expires`; expired or incomplete ones are not
applied and are reported. The comparison separates new failures, first-time findings, fixes, accepted risks and
controls that can no longer be verified, and warns about another instance, catalog, configuration, options or
origin. Controls marked `depends_on_origin` (D2.06) are never counted as fixed or new when the origin changed.

**Data handling.** Output files are created 0600 in a 0700 folder and never overwritten. The key hash is a SHA-256
prefix, not the first characters of the token. `api_base` is stored without credentials or query string.
`--pseudonymize` replaces e-mail addresses with stable, optionally salted pseudonyms. The key is only read from the
environment or the prompt, and is not sent over plain HTTP to a non-internal host. `results_*.json` records the run
options and the catalog and configuration hashes; the report shows a banner for `--insecure`.

**Report.** Collection issues and informational notes are separate sections; the navigation includes every section
present; counts read correctly for one and many; every text color reaches WCAG AA in both themes (checked by a test)
and «high» (orange) and «medium» (yellow) are distinguishable.

**Visibility.** `-v` and `--log` show every request and control; the certificate check has one overall time limit
with at most 5 s per address, and Ctrl-C ends cleanly (exit 130). Results that depend on what the API returns say
so: D5.03 and D5.14 warn when no deployment reports the field, and D5.01 explains that an API that hides `api_key`
cannot show whether keys are references. Personal data in the outputs is announced at the end of every run.

**Dead addresses.** A host with an unreachable address (typically IPv6) made every request wait the whole
`--timeout` before the working address was tried: an external run took 431 s for 21 requests. Connections now give
each address at most 5 s and remember which one worked and which failed, so the wait is paid once; skipped addresses
are listed in the notes. The HTTPS path is covered by tests against a real local TLS server with a throwaway
certificate (they are skipped if `openssl` is missing).

## Decisions

- **Conflicting recommendations.** The control with the higher severity wins, then the one with the heavier domain;
  the other recommendation is reworded so it does not undo the first. Case D1.01 / D2.04: where `/openapi.json` is
  the only API source of the LiteLLM version, closing the documentation with `NO_DOCS` (D2.04, medium) would leave
  the compromised-version check (D1.01, critical) unverified. D2.04 therefore recommends blocking *anonymous* access
  at the ingress instead.
- **Incomplete reads are not partial results.** A ratio computed over part of the inventory can pass when the
  missing part is the bad one, so an incomplete inventory is reported as not verified.
- **D5.03** accepts rpm or tpm per deployment: either one gives the router a capacity figure for that deployment.
- **`sin_guardrails`** is still accepted as a `model_info` field, because deployments audited before the translation
  already use it.
- **Package layout.** The modules live in `litellm_audit/` so an installation does not put generic top-level modules
  (`engine`, `report`, `version`…) into `site-packages`, and the JSON files travel as package data.

## Validated against a real LiteLLM

- A personal key whose user is limited to one model gets 403 `user_model_access_denied` for any other model, so
  `user_models_limit_keys: true` is right. `/v1/models` listed every model of the proxy for that key: it does not
  show what a key can use.
- `/health/readiness` does not include `litellm_version`; `/openapi.json` does, and `/key/list` sends no
  `x-litellm-version` header.
- `/ui/` answers 200 with the application shell to anyone, while `/key/list`, `/user/list` and `/team/list` answer
  401. `/ui/login` answers 307 to an `http://` URL: the reverse proxy does not forward the scheme (D2.07).
- `/docs`, `/redoc` and `/openapi.json` are public (D2.04). `/metrics` answers 401.

## Open

### P7

Procedure in [tools/VERIFY_P7.md](tools/VERIFY_P7.md).

1. **Run the external pass from outside the network.** A pass labelled «external» but launched from inside proves
   nothing about Internet exposure; the tool only echoes the declared origin.
2. **Count the documented routes.** The first pass cut `/openapi.json` at 300 KB; the current script reads up to 8 MB.
3. **Server side:** send `X-Forwarded-Proto: https` and enable HSTS on the reverse proxy; restrict `/ui/` and the
   anonymous documentation from the Internet without closing `/openapi.json` to the audit (see the D1.01 / D2.04
   decision).
4. **`include_team_keys`**: on an instance without team keys it adds no rows, so it cannot be told whether the
   parameter works there.

### To validate against a real LiteLLM

- Version-dependent fields: `created_by`, `last_active`, `allowed_routes`, `mode`, `total_pages`. When missing, the
  controls are not verified, which is safe but lowers the coverage.
- The masking pattern of `api_key` in `/model/info`, on which D5.01 depends.
- The official advisory behind each entry of `compromised_versions` (their `source` is empty).

### Beyond phase 1

- **Other sources:** 16 controls need the configuration, the host, PyPI, a scanner, the database, the directory or
  active tests, and 2 need the spend logs (phase 2). 11 are questionnaire items. D6.05 and D7.05 need Enterprise
  audit logs (phase 3).
- **Not done:** CSV or Markdown export of findings, a trend over more than two audits, a remediation plan view,
  signing the report, a pre-flight warning when the audit key does not expire, and a notice to the SOC before the
  anonymous probes. The license is still to be decided by the owner (`pyproject.toml` says «Proprietary»).
