# DAT-529 item 5 — parser break-proof runbook

Proof that CI gates the agtype parser and the RETURN-arity splitter. A local
red run does NOT satisfy the ticket (the ticket's own Done criterion: "a broken-parser
change fails the build"). The parent agent must run the commands below **after
the PR branch is pushed**, on a **throwaway branch** that is deleted afterwards.

**Prerequisite:** the parent agent should re-verify the branch is still green
before mutating it (unittest suite OK) and re-check that the mutation sites
still exist (the `assert old in s` below fails loudly if app.py drifted).

## Mutation A — break parse_agtype (agtype suffix handling)

```bash
BASE="<PR branch>"        # e.g. hermes/dat-529-tests-ci-parser-units-age-integration-browser
git fetch origin
git checkout -b dat529-break-proof "$BASE"

python3 - <<'PY'
from pathlib import Path
p = Path("app.py"); s = p.read_text()
old = 's = re.sub(r"::(vertex|edge|path)\\b", "", s)'
assert old in s, "mutation site A drifted — update this runbook"
p.write_text(s.replace(old, "pass  # DAT-529 break-proof: agtype suffix strip removed"))
PY

# local sanity — this MUST be red (2 failures) before pushing:
python3 -m unittest tests.test_parsers -v 2>&1 | tail -3
# observed 2026-12-26: FAIL test_path_nested + ERROR test_agtype_path_with_comma_inside_property_string

git commit -am "DAT-529 break-proof: break parse_agtype (throwaway branch)"
git push -u origin dat529-break-proof

# wait for CI, then capture the failing run URL:
gh run list --branch dat529-break-proof --limit 3
# expected: `test` job red — unittest failures in tests.test_parsers
# (link the run URL in the ticket; that run IS the item-5 evidence)

git checkout "$BASE"
git branch -D dat529-break-proof
git push origin --delete dat529-break-proof
```

Expected failing tests (verified locally on 2026-12-26, suite otherwise green):
- `tests.test_parsers.TestParseAgtype.test_path_nested` — FAIL
- `tests.test_parsers.TestParserEdgeCases.test_agtype_path_with_comma_inside_property_string` — ERROR

CI effect: the `test` job (unit tests under coverage) goes red. The `matrix`
job goes red too, but through `test_path_agtype_roundtrip`, NOT
`test_vertex_agtype_roundtrip`: a path's agtype array carries NESTED
`::vertex`/`::edge` suffixes that only the full suffix strip (regex 1)
removes. A lone vertex keeps a TRAILING `::vertex`, which the second regex
(`::type$`) still strips — so the single-vertex roundtrip SURVIVES mutation
A (verified live 2026-12-26, r2). The path test exists to close that gap.
Any red run is the proof; link it in the ticket and delete the branch.

## Mutation B — break RETURN arity (naive comma split)

Same branch lifecycle as Mutation A (fresh throwaway branch off "$BASE",
mutate, verify red locally, push, capture the failing run, delete). Use this
mutation script in place of Mutation A's:

```bash
python3 - <<'PY'
from pathlib import Path
p = Path("app.py"); s = p.read_text()
old = "items = [i for i in split_top_level(projection) if i]"
assert old in s, "mutation site B drifted — update this runbook"
p.write_text(s.replace(old, "items = projection.split(',')"))
PY

# local sanity — MUST be red (5 failures) before pushing:
python3 -m unittest tests.test_parsers -v 2>&1 | tail -3
# observed 2026-12-26, all FAIL: test_single_variable, test_three_columns_with_limit,
# test_quoted_comma_is_not_a_separator, test_return_columns_ignore_order_by_skip_limit_tail,
# test_return_null_bare_is_positional_name

git commit -am "DAT-529 break-proof: break RETURN arity (throwaway branch)"
git push -u origin dat529-break-proof
gh run list --branch dat529-break-proof --limit 3
# capture the failing run URL; then same cleanup as Mutation A
```

CI effect: the `test` job goes red on the five RETURN-arity failures above —
proof that the arity pinning (quoted commas, positional naming) is gated by CI.

## Why two mutations

- Mutation A proves the **agtype** contract is gated (suffix stripping).
- Mutation B proves the **RETURN-arity** contract is gated (top-level comma
  splitting). Together they cover the ticket's "break the agtype or
  RETURN-arity parser" criterion; run either one (or both) once the PR branch
  is pushed.
