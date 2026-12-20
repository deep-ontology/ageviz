# AGEViz FAQ

## Why does Connect fail / "connection refused"?

Work through this list — the specific error is always shown in the status bar at
the bottom of the viewer, and `Connect` reports the raw psycopg2 message:

1. **Wrong host for the deployment.** `AGEV_HOST=localhost` inside the AGEViz
   *container* is not your database on the host machine. From Docker use
   `--network host`, `host.docker.internal`, or the service DNS name; from
   Kubernetes the in-cluster DB is `ageviz-db` (see `deploy/base/`).
2. **PostgreSQL is listening, AGE is not installed.** The connection needs the
   `age` extension available in the target database
   (`CREATE EXTENSION age; LOAD 'age'; SET search_path = ag_catalog, "$user", public;`).
   `/api/connections/test` (Saved servers → **Test**) reports the AGE version it
   actually sees — no `age` in `server_version` means the extension isn't there.
3. **Auth rejected.** Check user/password against `pg_hba.conf`; the AGEViz DB
   image (`ghcr.io/deep-ontology/ageviz-db`) ships a placeholder Secret you must
   patch before real use.
4. **AGEViz itself down?** `GET /healthz` must answer 200 — that is what the
   k8s probe watches.

## Why do `vector` / `halfvec` columns display as raw text?

The Table tab prints every non-agtype column in its textual form, and pgvector
embeddings are textually long: a `halfvec` column shows up as its literal
`[0.039, 0.071, ...]` bracket form, a `vector` likewise. AGEViz never truncates
or "prettifies" data columns silently — what you see is exactly what PostgreSQL
returns. If the display is too wide, slice or cast in **SQL mode**, e.g.

```sql
SELECT id, left(embedding::text, 60) AS embedding_head FROM items;
```

Only agtype columns (vertices, edges, paths) are parsed into the Graph tab;
plain `vector`/`halfvec` values are data, not graph structure.

## Do I have to log in? (auth modes)

It depends on how the server was started — AGEViz has two modes:

- **Open-viewer mode (default).** No `AGEV_USERS_FILE` configured (this is also
  the k8s deployment's state) → no login gate at all; anyone who can reach the
  port gets the viewer, and the **Sign out** button is hidden. `/api/meta`
  reports `auth:false` so you can confirm the mode programmatically.
- **Login mode.** Set `AGEV_USERS_FILE` to a JSON file of argon2/bcrypt
  password hashes (see the README's *Login & sessions* section). Every route
  except `/healthz` and the login page then requires a session; failed logins
  rate-limit per username. `AGEV_AUTH_ENABLED=0` forces open mode even if a
  users file is present.

The saved-servers vault is separate: it needs `AGEV_VAULT_FILE` + `AGEV_VAULT_KEY`
and is not keyed by login user (AGEViz is open access by design).

## How do I deploy AGEViz on Kubernetes?

Kustomize manifests live in `deploy/`:

```sh
kubectl apply -k deploy/overlays/dev   # NodePort for quick testing
# or: kubectl apply -k deploy/base
```

That brings up the viewer Deployment + Service **and** an Apache AGE + pgvector
database (Deployment, PVC, Service, credential Secret). Before anything shared:
patch `db-secret.yaml`'s placeholder password via an overlay. The viewer
container is stateless; anything durable (login users, vault) must be mounted in
via Secrets/volumes (`AGEV_USERS_FILE`, `AGEV_VAULT_FILE`, `AGEV_VAULT_KEY`).
Verify with `kubectl get pods` (Ready) and `curl http://<node>:<nodeport>/healthz`.

## How do I export or share the current graph?

Three ways, all from the viewer:

- **PNG** — downloads the canvas exactly as drawn (vis-network raster).
- **SVG** — the graph is re-drawn as vector shapes from the node/edge data
  itself (vis-network has no SVG serializer), so it stays crisp and editable.
- **Shareable snapshot** — the current view (server fields, graph, query,
  filters, node layout) is serialized into a `#snap=` URL hash; opening that
  URL restores the view. The **password is never included** — recipients need
  their own credentials to connect.

## Why is my result capped at 200 rows / 500 nodes?

Server-enforced result caps, not a bug: queries without an explicit `LIMIT`
return 200 rows, every query path clamps at 1 000 rows (with a `truncated`
notice, never an error), and the Graph tab draws at most 500 nodes / 500 edges —
a "showing N of M" banner tells you when that happened. The live values are
published at `GET /api/meta` (`caps.py` is the single source of truth). Add an
explicit `LIMIT` to lift the default, and a tighter `WHERE` clause to draw less.
