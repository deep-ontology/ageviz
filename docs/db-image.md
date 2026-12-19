# AGEViz database image — Apache AGE + pgvector (DAT-565)

`db/Dockerfile` builds a database image that pairs Apache AGE 1.6.0 with
pgvector, for queries that mix graph traversal and vector similarity in one
PostgreSQL instance.

## How it's built

The base is the **official `apache/age` image** — AGE 1.6.0 ships precompiled
(`shared_preload_libraries=age`, extension created on first boot via the
base image's `00-create-extension-age.sql`).

pgvector is **not** built from source: the base image's PGDG apt repository
(`apt.postgresql.org`, Debian trixie) already carries a pgvector package for
its PostgreSQL major version. This was verified against the pulled image
before writing the Dockerfile:

- `apache/age:release_PG16_1.6.0` → PostgreSQL 16.10, candidate
  `postgresql-16-pgvector 0.8.7-2.pgdg13+1` (also `1.0.0-1.pgdg13+1`).

The package version is pinned via the `PGVECTOR_VERSION` build arg for
reproducible builds. An init script (`db/01-create-extension-vector.sql`)
enables the `vector` extension in the initial database alongside the `age`
extension the base already creates.

## Build

```sh
# PG16 (default): apache/age:release_PG16_1.6.0 + postgresql-16-pgvector
docker build -t ageviz-db:PG16_1.6.0 db/

# PG17 variant: same recipe against apache/age:release_PG17_1.6.0
docker build \
  --build-arg AGE_TAG=release_PG17_1.6.0 \
  --build-arg PG_MAJOR=17 \
  -t ageviz-db:PG17_1.6.0 db/
```

## Run

```sh
docker run -d --name ageviz-db -p 5432:5432 \
  -e POSTGRES_PASSWORD=postgres ageviz-db:PG16_1.6.0
```

Both extensions exist in the default database immediately:

```sql
SELECT extname, extversion FROM pg_extension ORDER BY extname;
-- age    | 1.6.0
-- vector | 0.8.7
```

Cypher needs the AGE session preamble as usual:

```sql
LOAD 'age';
SET search_path = ag_catalog, "$user", public;
SELECT * FROM cypher('g', $$ MATCH (n) RETURN n $$) AS (n agtype);
```

For other databases (not just the initial one), run
`CREATE EXTENSION age; CREATE EXTENSION vector;` once per database.

## Verification status

The PG16 image was built and smoke-tested locally (2026-12): `age 1.6.0` and
`vector 0.8.7` both load, a `vector(3)` table answers `<=>` cosine queries,
and `create_graph()` + Cypher create/return work in the same container.
The PG17 variant uses the identical, verified mechanism but has not been
built locally. No image has been pushed to GHCR yet — push is out of scope
for this ticket.
