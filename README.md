# AGEViz

[![CI](https://github.com/deep-ontology/ageviz/actions/workflows/ci.yml/badge.svg)](https://github.com/deep-ontology/ageviz/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**A graph viewer for Apache AGE that actually draws `MATCH ... RETURN a, e, b`.**

Every stock AGE viewer fails at this. We verified it against a live AGE 1.6.0 instance:

| Viewer | Table view | Graph view for cypher results | Cause |
|---|---|---|---|
| `skaiworldwide/agviewer` | works | **blank** | backend never sends `metadata.rows`, which its own frontend reads; the generic vertex/edge builder in the bundle has no call site — only an AgensGraph `la_*` path renderer is wired |
| `apache/age-viewer` (upstream, 2024-03) | works | **blank** | cypher results render table-only; graph components consume AgensGraph graph-result format |
| **AGEViz** | works | **works** | builds nodes and edges from agtype vertices/edges/paths directly |

*Screenshot coming with v0.1.0 — the UI smoke test is tracked in the issue tracker.*

## Quickstart

```bash
docker run -p 8000:8000 ghcr.io/deep-ontology/ageviz:latest
# or
docker build -t ageviz . && docker run -p 8000:8000 ageviz
```

The release workflow publishes a multi-arch image (`linux/amd64`, `linux/arm64`) to the
organization namespace:

- `ghcr.io/deep-ontology/ageviz` — canonical, published by `.github/workflows/release.yml`
  (`ghcr.io/${GITHUB_REPOSITORY}`). Public pull once the package visibility flip lands
  (tracked in PR #8); until then authenticate first:
  `echo "$TOKEN" | docker login ghcr.io -u <you> --password-stdin`.

Tags: `latest` (default-branch runs only), `<minor>` (e.g. `0.1`), and the exact version
from the tag (e.g. `0.1.1`).

Open <http://localhost:8000>, enter host / port / database / user / password, click **Connect**, then **Run**.

### Run from source

```bash
# Python 3.9+; psycopg2-binary is the only non-stdlib runtime dep that matters,
# plus the auth/vault extras (all pinned in the Dockerfile):
pip install psycopg2-binary==2.9.9 argon2-cffi==25.1.0 bcrypt==5.1.0 cryptography==51.0.1
python3 build_html.py   # inlines vendor/vis-network.min.js into index.html
python3 app.py          # serves http://localhost:8000
```

### Point AGEViz at your AGE server

The viewer itself is stateless — it connects out to PostgreSQL with the Apache AGE
extension. Tell it where that server lives with `AGEV_HOST` (server address) and
`AGEV_PORT` (the PostgreSQL/AGE port, `5432` unless you remapped it):

```bash
AGEV_HOST=age-db.internal AGEV_PORT=5432 AGEV_DB=postgres AGEV_GRAPH=my_graph python3 app.py
```

`AGEV_HOST`/`AGEV_PORT` prefill the connect form and enable auto-connect (password
stays empty until you type it). The viewer's own HTTP port is `PORT` (default
`8000`) — don't confuse the two. See [Configuration](#configuration) for every
variable, and [docs/FAQ.md](docs/FAQ.md) for troubleshooting.

Optional server-side defaults (so the password never touches the browser):

```bash
docker run -p 8000:8000 \
  -e AGEV_HOST=127.0.0.1 -e AGEV_PORT=5432 \
  -e AGEV_DB=postgres -e AGEV_USER=postgres -e AGEV_PASSWORD=secret \
  -e AGEV_GRAPH=my_graph ageviz
```

## What it does

- **Plain Cypher in, graph out.** You type
  `MATCH (a)-[e]->(b) RETURN a, e, b LIMIT 200` — the backend generates the
  `SELECT * FROM cypher('graph', $$ ... $$) AS (a agtype, e agtype, b agtype)`
  boilerplate from your `RETURN` projection. No column declarations, ever.
- **agtype → JSON** for vertices, edges and paths (`::vertex` / `::edge` suffixes stripped, paths unpacked recursively).
- **Graph and table tabs** over the same result, node inspection on click, PNG export.
- **Zero frontend build.** One HTML file with vis-network inlined — no CDN, no npm, works offline.
- **Session-scoped connections.** Credentials live server-side; the browser only posts them once on connect.
- **Server-enforced result caps.** Queries without an explicit `LIMIT` return 200 rows; the hard ceiling is
  1 000 rows on every query path (Cypher, raw SQL, graph listing) — over-limit results are clamped with a
  `truncated` notice, never an error. The graph view draws at most 500 nodes / 500 edges and shows a
  "showing N of M" banner. `GET /api/meta` publishes the live values (`caps.py` is the single source of truth).

## How AGEViz compares

| | AGEViz | pgAdmin 4 | Neo4j Browser | GraphDB Workbench |
|---|---|---|---|---|
| **Scope** | Apache AGE graph viewer: Cypher in, drawn graph out | General PostgreSQL server administration | Console for Neo4j databases only | RDF / SPARQL triple-store workbench (Ontotext GraphDB) |
| **AGE support** | First-class — native agtype vertices/edges/paths, AGE 1.5–1.7 | Runs `cypher()` as SQL, results only as text tables — no graph rendering | None — speaks Neo4j's Bolt protocol, cannot reach PostgreSQL | None — targets RDF stores, not AGE property graphs |
| **Price** | Free, Apache-2.0 | Free (PostgreSQL Licence) | Free (Community; Enterprise features paid) | Free tier; commercial licences above it |
| **Self-host** | Yes — one stateless container, zero external services | Yes — desktop app or server deployment | Served by the Neo4j database itself | Yes — Docker / Kubernetes |

*(the table at the top of this file is a different cut: which stock AGE viewers
actually draw `MATCH ... RETURN a, e, b` — AGEViz is the only one here that does.)*

## Requirements

- PostgreSQL 17, 18 or 19 (with the AGE extension installed)
- Apache AGE 1.5 / 1.6 / 1.7 — see the compatibility matrix in [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) *(tracked: PG 19 support depends on an upstream AGE release; latest stable AGE 1.7.0 targets PG 18)*

## Configuration

| Env var | Meaning |
|---|---|
| `PORT` | HTTP port (default `8000`) |
| `AGEV_HOST` / `AGEV_PORT` | default database host/port |
| `AGEV_DB` / `AGEV_USER` / `AGEV_PASSWORD` | default credentials |
| `AGEV_GRAPH` | default graph |
| `AGEV_VISION_URL` / `AGEV_VISION_KEY` / `AGEV_VISION_MODEL` | OpenAI-compatible endpoint powering the "Improve colours" advisor; the feature is hidden unless URL **and** model are set (key optional) |

| `AGEV_USERS_FILE` | path to the JSON users file (see below); required to log in |
| `AGEV_SESSION_TTL` | login session lifetime in seconds (default `28800` = 8 h) |
| `AGEV_VAULT_FILE` | path to the saved-connections vault file (see below); when unset (or `AGEV_VAULT_KEY` unusable) the Saved servers feature is disabled and the UI hides its sidebar |
| `AGEV_VAULT_KEY` | Fernet key encrypting the vault contents — a 32-byte urlsafe-base64 string (see below) |
| `AGEVIZ_ONTOLOGY_TTL` | seconds the schema ontology (derived from the live catalog for the AI query helper) is reused before a rebuild — default `300`, `0` = rebuild every request; see [docs/ontology.md](docs/ontology.md) |

### Login & sessions (DAT-622)

The viewer is gated: every route except `/healthz` and the login page requires a
signed-in session. Unauthenticated browsers get a login page; `/api/*` answers
401. Sessions are server-side (`AUTH_SESSIONS` with an absolute expiry) behind an
HttpOnly `agev_auth` cookie, and `Sign out`/`POST /api/logout` invalidates the
session on the server — clearing the cookie alone is not enough. Failed logins
rate-limit per username: after 5 failures the account locks for 30 s, doubling
per extra failure up to 15 min.

Users come from a JSON file whose path you provide via `AGEV_USERS_FILE` — keep
it outside the repo (a mounted secret). Passwords are stored only as argon2 or
bcrypt hashes, never plaintext:

```json
{
  "users": [
    {"username": "you", "password_hash": "$argon2id$..."},
    {"username": "ci-bot", "password_hash": "$2b$12$..."}
  ]
}
```

```bash
# generate a hash
python -c "from argon2 import PasswordHasher; print(PasswordHasher().hash('your-password'))"
# or: python -c "import bcrypt; print(bcrypt.hashpw(b'your-password', bcrypt.gensalt()).decode())"
```

Without `AGEV_USERS_FILE` nobody can log in (fails closed).

When `AGEV_HOST` and `AGEV_USER` are set, the UI auto-connects and the password field can stay empty.
`GET /api/meta` reports whether the colour advisor is available (`vision.available`) so the UI can hide it.
The luminance-based default label colouring never depends on the advisor — it works fully offline.

### Saved servers (DAT-623)

pgAdmin-style saved connections: a "Saved servers" sidebar section where a click
on a server fills the connection fields (including its password) and connects in
one step; ✎ / right-click opens an edit dialog with **Test** (a real psycopg2
probe that reports latency, the AGE extension version and the graph list) and
**Delete**; the 💾 **Save** button registers/updates a profile from the current
connection fields, with a *save password* checkbox (on by default).

Storage: profiles live in ONE JSON vault file whose **entire contents are
encrypted at rest** with Fernet (from `cryptography`), atomically written and
chmod 600. It is NOT keyed by login user — AGEViz is open access, so every
profile sits in one shared namespace: `{"default": {"<server name>": {...}}}`
with fields `name, host, port, database, graph, user, password (encrypted),
notes`. Passwords are additionally encrypted as standalone Fernet tokens inside
that already-encrypted document. The plaintext password exists only transiently
in memory: it is never on disk, never in any GET response, and never persisted
client-side (no cookies, no localStorage).

API (all behind the request gate): `GET /api/connections` (list **without**
passwords), `POST /api/connections` (create/update), `POST
/api/connections/test` and `POST /api/connections/<name>/test` (connect +
graph listing → `ok/latency_ms/graphs/server_version` or `ok:false/error`),
`POST /api/connections/<name>/connect` (one-click config hand-off, password
included), `DELETE /api/connections/<name>`.

Setup:

```bash
# generate a key (do this once per deployment, keep it secret):
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# e.g. docker-compose / k8s:
#   AGEV_VAULT_FILE=/etc/ageviz/connections.json   (host-mount or secret volume)
#   AGEV_VAULT_KEY=<the generated key>             (secret, not in the repo)
```

With `AGEV_VAULT_FILE` unset, or a missing/unusable key, the feature fails
closed: every endpoint reports "disabled" and the sidebar stays hidden.

## Development

```bash
python3 build_html.py          # inlines vis-network into index.html
python3 -m unittest discover -s tests -v
python3 app.py                 # http://localhost:8000
```

## FAQ

See [docs/FAQ.md](docs/FAQ.md) — connection errors, halfvec/vector column display,
auth modes, Kubernetes deployment, exporting the graph, and result caps.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

## Pre-commit (ruff + unit tests)

Every commit runs **ruff** (lint + format) and the **full unit suite** before it lands:

```bash
pip install pre-commit && pre-commit install   # once per clone
```

Config: `.pre-commit-config.yaml` + `ruff.toml` (rules: E/F/W/I, long lines ignored).
The unit-test hook resolves a pytest-capable python via `scripts/pre_commit_tests.sh`
(repo venv → `$AGEVIZ_PYTHON` → sibling checkout venv → PATH). CI runs the same
`ruff check` as a required lint job.
