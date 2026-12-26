# CI test matrix (DAT-529)

What CI actually runs per `(PostgreSQL, Apache AGE)` combination, and what is
excluded — with the reason — from the GitHub Actions version matrix.

## Version matrix: PG 17/18/19 × AGE 1.5/1.6

| PostgreSQL | AGE 1.5.x | AGE 1.6.x |
|---|---|---|
| 17 | excluded — no released `apache/age` image | **run** — `apache/age:release_PG17_1.6.0` |
| 18 | excluded — no released `apache/age` image | excluded — no released `apache/age` image |
| 19 | excluded — no upstream PG19 build at all | excluded — no upstream PG19 build at all |

The Actions `matrix` job runs only cells with a **released image**; today that
is exactly one cell (PG 17 + AGE 1.6.0). Adding a future cell is one `include:`
entry in `.github/workflows/ci.yml`.

## Why the other cells are excluded

Image availability was checked against Docker Hub on 2026-12-26
(`hub.docker.com/v2/repositories/apache/age/tags`):

- AGE 1.5.x ships for PG 11–16 only (`release_PG11_1.5.0` …
  `release_PG16_1.5.0`). PG 17/18/19 × 1.5 has no image to run — there is no
  AGE 1.5 build for any PG > 16.
- AGE 1.6.x ships for PG 14–17 (`release_PG14_1.6.0` … `release_PG17_1.6.0`).
  PG 18 × 1.6 has no released image; PG 18 support starts with AGE 1.7.0.
- No upstream AGE build for PG 19 exists (any version line).

## Coverage gate

CI runs the unittest suite under `coverage` and fails below the floor:

    coverage run --include="app.py,caps.py" -m unittest discover -s tests
    coverage report --precision=2 --fail-under=85

- **Gate: 85% at `--precision=2`** (`coverage==7.18.0`).
- Measured on 2026-12-26: **86.57%** (741 of 856 statements in `app.py` +
  `caps.py` under the full unittest suite; `caps.py` 100%, `app.py` 86%).
- The gate sits 1.57pp below the measured value: a buffer for dependency /
  Python-version drift; a real loss of covered statements beyond the buffer
  fails the build. `--precision=2` matters: coverage.py compares the ROUNDED
  total, so at the default precision 0 a measured 85.5% would display (and
  pass) as 86.
- Note: the live-AGE integration module skips without a server, so the
  coverage number is identical with or without AGE reachable.

## Newer AGE lines (informational)

Out of the 1.5/1.6 ticket scope, recorded so the exclusions above stay honest:
`release_PG17_1.7.0`, `release_PG18_1.7.0` and `release_PG18_1.8.0` exist on
Docker Hub (checked 2026-12-26). See docs/COMPATIBILITY.md for the tested
status of the 1.7.x line.
