# P7 manual verification

P7 groups three behaviors of a real LiteLLM that a simulator cannot reproduce faithfully. This guide
explains how to check them and what to send so the result can be analyzed without sharing secrets.
The open items are listed in [REVIEW.md](../REVIEW.md#p7).

| Point | Question | Affects |
|---|---|---|
| A | What does the admin UI serve without a session, and from where is it reachable? | `D2.06`, `D2.07` |
| B | Does `/key/list` with `include_team_keys=true` repeat rows? | key counts |
| C | Are `/docs`, `/redoc` and `/openapi.json` public, and how many routes does the schema document? | `D2.04`, `D1.01` |

## Option A: `tools/verify_p7.py` (recommended)

Read-only: it writes nothing to the proxy and changes no configuration.

```bash
export LITELLM_URL="https://litellm.example.com"
export LITELLM_ADMIN_KEY="sk-..."      # or leave it unset and type it at the prompt
python3 tools/verify_p7.py --origin internal
```

Then, from where the users are (outside the VPN, another network, home):

```bash
python3 tools/verify_p7.py --origin external
```

Two passes are needed because `D2.06` and `D2.04` are exposure controls: a `/ui/` that answers inside the
network and not from the Internet is well configured, and the same `/ui/` answering from anywhere is the
finding. **Run the external pass from outside the network**: a pass labelled `external` but launched from
inside proves nothing about Internet exposure.

The script writes `p7_<date>_<origin>.json` with mode `0600`. For each probed route it records the HTTP status,
`Location`, `Content-Type`, size and response time, plus content markers without keeping the content (`<title>`,
password field, login text, HTML, JSON, mentions of LiteLLM). For the inventory it records pages, rows, unique
tokens and duplicates (token hash, alias hash, whether it has a team). For the version it records what
`/health/readiness` and `/openapi.json` expose, and how many routes the schema documents.

It never stores the `Authorization` header, the administrator key, tokens or aliases in clear, response bodies,
cookies or user data. Aliases are reduced to a hash because an alias may be a person's name or e-mail.

Exit codes: `0` diagnostic done; `2` no route answered (URL, network, proxy or certificate). With an internal
certificate, `--insecure` helps to diagnose, but the JSON is then marked `"insecure": true` and is not TLS
evidence.

## Option B: by hand with `curl`

If the host does not allow running scripts. Record **status, `Location` and `Content-Type`**, never the full body
(it contains user data).

```bash
# A. Admin UI
curl -sS -o /dev/null -D - "$LITELLM_URL/ui/"
curl -sS -o /dev/null -D - "$LITELLM_URL/ui/login"
curl -sS "$LITELLM_URL/ui/" | grep -Eoi 'type="password"|<title>[^<]*' | head -3

# C. Documentation
for r in /docs /redoc /openapi.json; do
  printf '%s ' "$r"; curl -sS -o /dev/null -w '%{http_code} %{content_type}\n' "$LITELLM_URL$r"
done

# B. Duplicate keys: counts only
for t in true false; do
  curl -sS -H "Authorization: Bearer $LITELLM_ADMIN_KEY" \
    "$LITELLM_URL/key/list?page=1&size=100&return_full_object=true&include_team_keys=$t" \
  | python3 -c 'import json,sys; k=json.load(sys.stdin).get("keys",[]); t=[x.get("token") for x in k];
print("include_team_keys=%s rows=%d unique=%d" % (sys.argv[1], len(t), len(set(t))))' "$t"
done
```

## How the results are read

| `/ui/` | Reading |
|---|---|
| `200` (application shell) or a redirect to the login | Published from that vantage point. `D2.06` passes from `internal` and fails from `external`. |
| `200` with a panel showing keys, models or users without login | The management API is open: `D2.01` fails. |
| `401`/`403`/`404` | Not served: `D2.06` passes. |
| `500`, `429` or no answer | `D2.06` stays not verified. |
| `Location: http://…` while auditing over HTTPS | The reverse proxy does not forward the scheme: `D2.07` fails (set `X-Forwarded-Proto: https`, enable HSTS). |

| `/docs`, `/redoc`, `/openapi.json` | Reading |
|---|---|
| `200` without credentials | `D2.04` fails. If it is intentional, record an exception; do not close `/openapi.json` with `NO_DOCS` while it is the only API source of the version (`D1.01` takes precedence). |
| `401`/`403`/`404` | `D2.04` passes. |
| Redirect to a login | Not verified: it cannot be stated that the route is closed. |

| Key inventory | Reading |
|---|---|
| Duplicates only with `include_team_keys=true` | The deduplication is needed and the `duplicate_keys` note is expected. |
| Duplicates also with `false` | Tokens are repeated in the database; deduplicating would hide something worth reporting. |
| No duplicates | The deduplication is only a safeguard. |
| Fewer rows than the UI shows | Pagination is not being walked: check `size` against `page_size` in that version. |

## Before sending anything

- Never paste the administrator key: the script reads it from `LITELLM_ADMIN_KEY` or the prompt and does not
  write it.
- Do not paste the HTML of `/ui/`: cookies, CSRF tokens and sometimes e-mails are inside. The `<title>` and
  whether `type="password"` exists are enough.
- On a shared host, move the JSON away and delete it afterwards: `rm p7_*.json`.
