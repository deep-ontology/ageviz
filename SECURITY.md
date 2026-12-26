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
  read-only query mode (DAT-525: `BEGIN READ ONLY` wrapper +
  `default_transaction_read_only=on` on the connection + a PostgreSQL-faithful
  guard on the final executed SQL — one statement per request, transaction-
  control and side-effect words rejected wherever PostgreSQL would treat them
  as code, "quoted" call bypasses rejected, read-shaped leading-keyword
  allowlist), row caps (DAT-625), the credential audit (DAT-525: no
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
- The DB role in the shipped manifests is `postgres` (superuser). Read-only
  mode is a write *guard*, not a superuser sandbox: SQL mode accepts only
  SELECT/WITH/VALUES/TABLE/SHOW (or EXPLAIN — including a parenthesized option
  list such as `(ANALYZE, VERBOSE)` — over those), exactly one statement per
  request, and a PostgreSQL-faithful scan of the executed SQL rejects
  transaction control, `COPY`/`PROGRAM`, `lo_import`/`lo_export`/`lo_create`/
  `lo_unlink`, `set_config` (plain or via "quoted" identifiers), the
  data-modifying verbs INSERT/UPDATE/DELETE/MERGE/TRUNCATE anywhere outside
  literals/comments (so a WITH-led data-modifying CTE cannot slip past the
  leading-keyword allowlist), and the common non-transactional side effects a
  read-only txn would otherwise permit and ROLLBACK would not undo:
  `nextval`/`setval`, `pg_terminate_backend`/`pg_cancel_backend`,
  `dblink`/`dblink_exec`/`dblink_connect`/`dblink_send_query`/`dblink_cancel`,
  the advisory-lock family INCLUDING the `pg_try_advisory_*` variants,
  `pg_reload_conf`, `pg_rotate_logfile`, `pg_sleep`/`pg_sleep_for`/
  `pg_sleep_until`, `pg_notify`, NOTIFY/LISTEN, and the `*_to_xml` family
  (`query_to_xml`, `table_to_xml`, `database_to_xml`, `cursor_to_xml`,
  `schema_to_xml` and their `*_xmlschema`/`*_and_xmlschema` variants), which
  executes SQL supplied as a literal and could hide any denied call from the
  word scan. That is still not a full
  sandbox: privileged READ functions (`pg_read_file`, `pg_ls_dir`,
  `pg_stat_file`, ...) are not enumerated by the word list, so a determined
  superuser is contained by query-text inspection only up to those. The honest
  mitigation is a dedicated non-superuser read role — see
  [Hardening checklist](#hardening-checklist).
- DAT-525 r3/r4 fail-closed lexer rules (each was a LIVE-confirmed committed-write
  escape on real AGE 1.6.0 before the fix): `--` comments end at `\r` as well
  as `\n`; `U&'…'`/`U&"…"` Unicode-escape literals are rejected outright
  (UESCAPE can set any escape character, so no faithful generic lexer exists);
  non-ASCII characters outside literals/comments are rejected (PostgreSQL
  identifiers and dollar tags may contain them — `é$$` is one identifier,
  `$é$` a valid tag — and the ASCII-only scanner cannot lex them faithfully).
  The non-ASCII check runs BEFORE any whitespace test, because Python's
  `str.isspace()` accepts U+00A0/U+2003/U+3000 which PostgreSQL treats as
  identifier bytes, not separators (r4); token-gap skipping uses an explicit
  ASCII whitespace set. A plain string with an ODD backslash run before ANY
  quote — closing OR doubled — is rejected (adjacent string constants across a
  newline concatenate and E'' escape mode propagates, making the boundary
  ambiguous); the parity check runs BEFORE the `''` doubling branch (r4 — r3
  checked only the close, so `'\''` slipped through). Comments between a
  quoted identifier and `(` still make it a call (`"lo_export"/**/(…)`);
  the EXPLAIN option-list scan skips comments, so a comment cannot hide the
  closing paren. Benign trade-offs: Unicode-escape literals and non-ASCII
  identifiers are refused even when harmless; non-ASCII INSIDE string
  literals is unaffected; a `LIKE '10\%' ESCAPE '\'`-style pattern ending a
  plain string in an odd backslash run is refused (fail-closed, r4 note 3).
- Cypher bodies get their own side-effect function scan (`_cypher_func_guard`):
  a cypher `RETURN` can call SQL functions — `RETURN pg_catalog.pg_reload_conf()`
  executed live before the fix — and the body sits inside a quoted literal
  where the SQL word scan cannot see it. The function-shaped subset of
  the denylist above is matched anywhere in the raw cypher text (fail-closed:
  a name inside a cypher string literal is also rejected). This applies in
  BOTH modes: in SQL mode a direct `SELECT * FROM cypher('g', $$…$$)` call is
  detected (plain or quoted `cypher`) and each dollar-quoted body is scanned
  the same way (r4 — r3 only guarded the cypher-mode branch, so SQL mode
  bypassed it). Since r5, when `cypher()` is called, the raw contents of every
  closed single-quoted / `E''` literal are scanned too (panel r4 S1). This
  closes a LATENT gap, not an open bypass: AGE 1.6.0 itself rejects any
  non-dollar-quoted cypher body with "a dollar-quoted string constant is
  expected" — live-verified for attack AND benign payloads (before/after
  transcripts on DAT-525) — so single-quoted bodies never executed on this
  engine. The quote-body scan is best-effort hardening on top, NOT a complete
  replacement for the engine behaviour: it reads raw literal text, so `E''`
  escape sequences can still obfuscate a name (`E'RETURN pg_reload\x5fconf()'`,
  `\n` word splits, names split across concatenated literals). The exact fix
  is to decode `E''` escapes before scanning (or refuse `E''` literals when
  `cypher()` is called); until then the engine's dollar-quote requirement is
  the effective containment for non-dollar bodies, and DAT-727 is the durable
  one. Benign trade-offs: with `cypher()` present, a string literal that
  merely names a forbidden function is refused even as data — including a
  GRAPH named after a denied function (the cypher-mode wrapper puts the graph
  name in a single-quoted literal, so a graph called `crosstab` is refused).
  Cypher DML words are deliberately NOT in this subset — they remain the
  rollback-contained residual below.
- SQL-in-literal execution beyond `*_to_xml`: `ts_stat`/`ts_rewrite` and
  tablefunc's `crosstab`/`crosstab2`/`crosstab3`/`crosstab4`/`crosstab_hash`/
  `connectby` also execute SQL supplied
  as a literal and are denied (r4 — `ts_stat($$SELECT … pg_reload_conf() …$$)`
  ran live before the fix). The side-effect denylist is still NOT exhaustive;
  the durable containment is a dedicated non-superuser read role (DAT-727;
  see [Hardening checklist](#hardening-checklist)).
- Server file-read / directory-listing functions are denied (r5):
  `pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `pg_stat_file`, the
  `pg_ls_logdir`/`pg_ls_waldir`/`pg_ls_tmpdir`/`pg_ls_archive_statusdir`
  variants and the PG16+ `pg_ls_replslotdir`/`pg_ls_logicalsnapdir`/
  `pg_ls_logicalmapdir` listings. These are superuser-only confidentiality reads a read-only
  transaction permits — live @3300eb7, `SELECT pg_read_file('/etc/hostname')`
  returned the container hostname and `pg_ls_dir('.')` listed PGDATA through
  the guard (panel r4 S1 named `pg_read_file`; the family was added with it).
- Cypher-mode DML on existing labels (`SET` / `DELETE` / `DETACH DELETE`) is
  not rejected by the SQL guard: the cypher body sits inside a dollar-quoted
  literal, which a SQL lexer cannot parse as cypher. AGE executes those writes
  through a path that does not honour PostgreSQL's read-only executor check,
  so they run inside the wrapper's `BEGIN READ ONLY` transaction and are undone
  by its `ROLLBACK` — verified live (DAT-525 r2 red-team): vertex count and
  properties unchanged after such probes, while `CREATE`/`MERGE` are rejected
  because AGE's label creation is DDL. The response reports success although
  nothing persists; containment is the rollback, not the read-only flag. A
  cypher-aware write-clause filter is future work.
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
| Per-IP rate limit | in-process fixed window (default 120/window, `AGEV_RATE_LIMIT`), POST/DELETE only, 429 + `Retry-After`, bucket map hard-capped at 4096 entries (stale prune, then oldest evicted) | `app.py` `_rate_check` |
| Secure cookie over TLS | `Secure` added when the socket is ssl-wrapped or `X-Forwarded-Proto: https` (proxy terminates TLS — see docs/tls.md) | `app.py` `_cookie_attrs`, `_is_tls` |
| Body cap & framing | 1 MiB (`AGEV_MAX_BODY`), 413 before the body is read; `Content-Length` must be a single header of 1–19 digits (duplicate headers, `+5`, `1_0`, and huge digit strings answered 400 — the cap avoids the integer-digit-limit crash); negative/unparseable values answered 400 with the connection closed; the consumed-body flag resets on EVERY request of a keep-alive connection (`handle_one_request`), and any response on a request whose declared body was not consumed — or that carries `Transfer-Encoding` — closes the connection (`Connection: close`), so leftover bytes can never be parsed as the next request | `app.py` `_body`, `_strict_cl`, `_framing_ok`, `handle_one_request`, `_BadLength` |
| Read-only query mode | `SET default_transaction_read_only = on` at connect, every query wrapped `BEGIN READ ONLY … ROLLBACK`, guard on the FINAL executed SQL (one statement per request; COMMIT/ROLLBACK/ABORT/END/`set_config`/`default_transaction_read_only`/COPY/PROGRAM/lo_import/lo_export/lo_create/lo_unlink, the DML verbs INSERT/UPDATE/DELETE/MERGE/TRUNCATE anywhere outside literals, and non-transactional side effects nextval/setval/pg_terminate_backend/pg_cancel_backend/dblink/dblink_exec/advisory-lock family/pg_reload_conf/pg_rotate_logfile/pg_sleep/NOTIFY/LISTEN rejected wherever PostgreSQL treats them as code; "quoted" call bypasses rejected; SELECT/WITH/VALUES/TABLE/SHOW leading-keyword allowlist with `EXPLAIN [ANALYZE | (option list)]` support), cypher body wrapped in a random dollar tag, optional `AGEV_QUERY_ALLOWLIST` regex hook | `app.py` `run_readonly_query`, `_scan_sql`, `_query_guard`, `_explain_inner`, `_dollar_tag` |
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
