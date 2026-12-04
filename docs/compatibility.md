# Compatibility matrix

Status of `(PostgreSQL version, Apache AGE version)` pairs for AGEViz.
Only pairs backed by a CI run count as supported.

| PostgreSQL | AGE 1.5 | AGE 1.6 | AGE 1.7 |
|---|---|---|---|
| 17 | verify | **verified — v0.1 dev** | verify |
| 18 | — | verify | verify |
| 19 | — | — | verify / pending upstream |

## Notes

- AGEViz 0.1 was developed and verified against **PostgreSQL 17.12 + AGE 1.6.0**
  (32 node / 33 edge graph, agtype vertices, edges and paths).
- The latest stable AGE release (1.7.0) is published for PostgreSQL 18.
- No AGE release claims PostgreSQL 19 support yet. PostgreSQL 19 rows are
  recorded here only once an upstream build exists; until then the viewer is
  version-agnostic at the wire level but untested there.

## What "verify" means

1. `apache/age` image (or a build) for that PG version starts.
2. The seed graph is created and a `MATCH (a)-[e]->(b) RETURN a,e,b` query returns rows.
3. AGEViz renders the same node/edge counts in the Graph tab as the Table tab reports.
4. The run is linked from CI.
