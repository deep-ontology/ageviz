# AGEViz security

How AGEViz's security model works, what the controls are, and how to deploy
it so the model actually holds. Security-relevant changes to `app.py` should
update this document.

## Reporting

Please report vulnerabilities privately via
[GitHub Security Advisories](https://github.com/deep-ontology/ageviz/security/advisories/new)
rather than a public issue.

## The model in one paragraph

AGEViz is a thin SQL/Cypher console in front of the database credentials you
configure. The login gate (DAT-622) is the security boundary: whoever passes
it can run the queries the configured DB user can run. Everything else — CSRF
tokens, rate limits, read-only mode, the encrypted vault — hardens that
boundary; none of it makes an untrusted network an acceptable place to expose
an unauthenticated AGEViz.

## Threat model

**Assets**: the DB credentials (env, vault), the AGEV_USERS_FILE users/hashes
file, the vault key, and every byte of database data the configured role can
read.

**Actors**:

- **A1 — unauthenticated network peer** (can reach the AGEViz port but has no
  login session). Stopped by: login gate, per-IP rate limit (DAT-525), login
  backoff (DAT-622), CSRF token required on every state-changing request.
- **A2 — authenticated viewer user** (passed the gate, or the deployment runs
  open mode, in which case A1 and A2 are the same person). Stopped by:
  read-only query mode (DAT-525: `BEGIN READ ONLY` wrapper + a lexical guard
  on transaction-control words + `default_transaction_read_only=on` on the
  connection), row caps (DAT-625), the credential audit (DAT-525: no
  credential ever returns in a response, is written to localStorage, or is
  logged).
- **A2b — a webpage the authenticated user visits** (CSRF). Stopped by:
  `SameSite=Lax` cookies plus the DAT-525 double-submit CSRF token required on
  POST/DELETE; `/api/login` is exempt (pre-auth) and relies on Lax + the
  per-username exponential backoff instead.
- **A3 — a malicious DB admin / log reader**. Stopped by: nothing reads or
  stores plaintext passwords outside process memory; the vault is Fernet-
  encrypted at rest; passwords are compared against argon2/bcrypt hashes; no
  request logging exists (`Handler.log_message` suppressed); errors surface
  DB messages without connection parameters; the AI/vision helpers redact
  key/URL/model from upstream errors (DAT-635).
- **A4 — oversized/malformed requests**. Stopped by: the 1 MiB body cap
  (413 before the socket is read), strict JSON parse, graph-name regex
  (`IDENT`), and the query word guard.

**Out of scope / accepted residual risks** (documented, not fixed):

- SQL mode runs the user's text as the configured DB role — whoever can use
  the viewer can read everything that role can read. The read-only mode blocks
  *writes*; it is not a data-access control.
- `/api/connect` accepts an arbitrary host by design (the viewer connects
  where you point it). An authenticated user can use AGEViz as a port-scanner
  / SSRF probe of networks the AGEViz pod can reach. Don't expose AGEViz to
  networks containing hosts your users must not probe.
- The DB role in the shipped manifests is `postgres` (superuser): superusers
  can `SET default_transaction_read_only = off` inside a read-only
  transaction, but cannot turn that into a write: every write would still
  need to execute in a transaction that AGEViz always starts READ ONLY, and
  the lexical guard blocks COMMIT/ROLLBACK/END/ABORT in submitted text. The
  honest mitigation is a dedicated non-superuser read role — see
  [Hardening checklist](#hardening-checklist).
- `/api/login` CSRF is accepted: cross-site POSTs don't carry the Lax cookies
  in modern browsers, and a forged login adds only a *session* (no data
  change) — plus per-username backoff throttles the abuse.
- Colours in localStorage are keyed by `user@graph`; no credential is ever
  written client-side (audited by `tests/test_dat525_security.py`).

## Open mode (unauthenticated AGEV_USERS_FILE unset) — what can happen

`AGEV_AUTH_ENABLED` defaults to "on iff AGEV_USERS_FILE is set". With no
`AGEV_USERS_FILE` and no explicit `AGEV_AUTH_ENABLED`, the app boots in
**open mode**: `_authed()` answers "anon" for every request and every route —
connect, query, saved servers, AI helper — serves **without login**.

An unauthenticated peer who can reach the port can therefore:

- use the whole viewer: connect to any host reachable from the server (SSRF
  into your internal network), browse graphs, run read-only queries;
- in the shipped `deploy/base` manifest the app is pre-configured with the
  in-cluster DB (`AGEV_HOST=ageviz-db`, `AGEV_USER=postgres`, password from
  the `ageviz-db-credentials` secret) — one click connects as **postgres
  superuser** and reads every database in the cluster;
- save server profiles to the shared vault (stored encrypted, but readable
  back by anyone who can reach the port);
- hammer the AI/vision endpoints if configured (rate limit applies).

**Shipped deployments that run this way (audited DAT-525):**

- `deploy/base/ageviz-deployment.yaml` — no `AGEV_USERS_FILE`, no
  `AGEV_AUTH_ENABLED` → **open mode in the default kustomize build**.
- `deploy/overlays/dev` (NodePort) — same image/env; widens network exposure
  on top.
- `docker-compose.yml` — `AGEV_USERS_FILE: ${AGEV_USERS_FILE:-}` defaults
  empty → open mode for the quickstart.
- Docs currently don't warn about it; this section is the warning.

The startup banner states the mode honestly now (DAT-525): `OPEN MODE — no
AGEV_USERS_FILE: anyone who can reach this port uses the viewer without
login…`.

**Recommendation for any shared deployment:** mount a users file (any
secret-mount pattern) and set `AGEV_USERS_FILE` (optionally
`AGEV_AUTH_ENABLED=1` to fail closed if it goes missing), keep the viewer off
the public internet without the TLS proxy of
[docs/tls.md](docs/tls.md), and give AGEViz a dedicated read-only DB role
instead of `postgres`.

## Controls reference (DAT-525)

| Control | Mechanism | Where |
| --- | --- | --- |
| CSRF token | double-submit `agev_csrf` cookie ↔ `X-CSRF-Token` header, compared with `secrets.compare_digest`, required on POST/DELETE after the auth gate; issued on entry GETs | `app.py` `_csrf_ok`, `_send` |
| Per-IP rate limit | in-process fixed window (default 120/window, `AGEV_RATE_LIMIT`), POST/DELETE only, 429 + `Retry-After`, stale buckets pruned over 4096 entries | `app.py` `_rate_check` |
| Secure cookie over TLS | `Secure` added when the socket is ssl-wrapped or `X-Forwarded-Proto: https` (proxy terminates TLS — see docs/tls.md) | `app.py` `_cookie_attrs`, `_is_tls` |
| Body cap | 1 MiB (`AGEV_MAX_BODY`), 413 before the body is read | `app.py` `_body`, `_BodyTooLarge` |
| Read-only query mode | `SET default_transaction_read_only = on` at connect, every user query wrapped `BEGIN READ ONLY … ROLLBACK`, lexical guard on COMMIT/ROLLBACK/ABORT/END/`set_config`/`default_transaction_read_only`/COPY/PROGRAM/lo_import/lo_export, optional `AGEV_QUERY_ALLOWLIST` regex hook | `app.py` `run_readonly_query`, `_query_guard` |
| Session/DB lifecycle | DB sessions carry their owning login session; a lazy reaper closes DB sessions whose login session expired or idle > `AGEV_SESSION_TTL`; logout/disconnect close explicitly | `app.py` `_reap`, `Session` |
| One-click connect | server-side from the vault profile; the stored password never returns to the browser | `app.py` `_connection_sub`, `_connect_core` |
| Credential audit | test-enforced: no `localStorage.setItem` beyond the colour palette, no password in list/connect responses, `VAULT_FIELDS` excludes password | `tests/test_dat525_security.py` |

## Hardening checklist

1. Set `AGEV_USERS_FILE` (argon2/bcrypt hashes only); consider
   `AGEV_AUTH_ENABLED=1` to fail closed.
2. Terminate TLS at a reverse proxy per [docs/tls.md](docs/tls.md) — the
   `Secure` cookie flag engages on `X-Forwarded-Proto: https`.
3. Give AGEViz a dedicated **non-superuser** DB role: CONNECT + USAGE on the
   graph schema, SELECT via AGE; no WRITE/ALTER on any table, no
   superuser/createrole/createdb.
4. Don't expose the port beyond the proxy; keep
   `deploy/overlays/dev` (NodePort) off shared networks.
5. Tune `AGEV_RATE_LIMIT` if many users share one egress IP.
