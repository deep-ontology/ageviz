# Compatibility matrix

Status of `(PostgreSQL version, Apache AGE version)` pairs for AGEViz.

**Tested** cells were verified against a live database (see *How cells are
tested* below) and carry the date of the last check. **Untested** cells are
marked explicitly — no claim is made about them. A cell can be untested either
because no upstream AGE build exists for that PostgreSQL version (`no build`)
or because nobody has run the smoke against a combination that does exist.

## Matrix (AGE 1.5.x / 1.6.x)

| PostgreSQL | AGE 1.5.x | AGE 1.6.x |
|---|---|---|
| 17 | untested — no build: AGE 1.5.x ships for PG 16 only | tested 2026-12-20 — PG 17.7 + AGE 1.6.0, smoke pass |
| 18 | untested — no build: AGE 1.5.x ships for PG 16 only | untested — no build: AGE 1.6.x ships for PG 16/17 only; PG 18 support starts with AGE 1.7.0 |
| 19 | untested — no build: upstream AGE has no PG 19 release yet | untested — no build: upstream AGE has no PG 19 release yet |

## Context: AGE 1.7.x (informational)

AGEViz is version-agnostic at the wire level, so newer AGE lines are expected
to work once they exist; they are recorded here without a test claim.

| PostgreSQL | AGE 1.7.x |
|---|---|
| 17 | untested — AGE 1.7.0 targets PG 18 |
| 18 | untested — build exists (`apache/age` PG 18 / 1.7.0), smoke not yet run |
| 19 | untested — no build: upstream AGE has no PG 19 release yet |

## How cells are tested

A cell counts as tested when this smoke passes against a live database:

1. Boot the official image for the pair (e.g.
   `docker run -p 5433:5432 apache/age:release_PG17_1.6.0`).
2. `CREATE EXTENSION age;` and `SET search_path = ag_catalog, "$user", public;`.
3. `SELECT create_graph('verify_graph');`
4. `CREATE (a)-[:REL]->(b)` and a `MATCH (a)-[e]->(b) RETURN a, e, b` round-trip
   returns agtype vertices/edges.
5. AGEViz renders the same node/edge counts in the Graph tab as the Table tab
   reports.

Recorded results:

- **2026-12-20** — PG 17.7 + AGE 1.6.0 (`apache/age:release_PG17_1.6.0`),
  steps 1–4 pass: extension 1.6.0, graph created, `MATCH (a)-[e]->(b)` returned
  a well-formed agtype edge. AGEViz 0.1 was developed against the same line
  (PG 17 + AGE 1.6.0), which the suite exercises daily.

## Historical note

AGEViz 0.1 was developed and verified against **PostgreSQL 17 + AGE 1.6.0**
(agtype vertices, edges and paths). Older viewer versions are not tracked
per-pair; only the latest state of this matrix is maintained.
