import unittest

from app import build_query, parse_agtype, return_columns, split_top_level


class TestReturnColumns(unittest.TestCase):
    def test_single_variable(self):
        self.assertEqual(return_columns("MATCH (n) RETURN n"), ["n"])

    def test_three_columns_with_limit(self):
        self.assertEqual(
            return_columns("MATCH (a)-[e]->(b) RETURN a, e, b LIMIT 200"),
            ["a", "e", "b"],
        )

    def test_aliases(self):
        self.assertEqual(
            return_columns("MATCH (a), (b) RETURN a AS x, b AS y ORDER BY x"),
            ["x", "y"],
        )

    def test_aggregate_gets_positional_name(self):
        self.assertEqual(return_columns("MATCH (n) RETURN count(*)"), ["col1"])

    def test_nested_expression(self):
        self.assertEqual(
            return_columns("MATCH (n) RETURN collect(n) AS nodes, count(n) AS c"),
            ["nodes", "c"],
        )

    def test_quoted_comma_is_not_a_separator(self):
        self.assertEqual(return_columns("RETURN 'a,b' AS s, n"), ["s", "n"])

    def test_no_return_clause(self):
        with self.assertRaises(ValueError):
            return_columns("MATCH (n)")


class TestParseAgtype(unittest.TestCase):
    def test_vertex(self):
        v = parse_agtype('{"id": 1, "label": "V", "properties": {"x": 2}}::vertex')
        self.assertEqual(v["label"], "V")
        self.assertEqual(v["properties"]["x"], 2)

    def test_edge(self):
        e = parse_agtype('{"id": 9, "label": "E", "start_id": 1, "end_id": 2}::edge')
        self.assertEqual((e["start_id"], e["end_id"]), (1, 2))

    def test_path_nested(self):
        p = parse_agtype(
            '[{"id": 1, "label": "V", "properties": {}}::vertex,'
            ' {"id": 9, "label": "E", "start_id": 1, "end_id": 2}::edge]::path'
        )
        self.assertEqual(len(p), 2)
        self.assertEqual(p[0]["label"], "V")

    def test_none(self):
        self.assertIsNone(parse_agtype(None))

    def test_quoted_string(self):
        self.assertEqual(parse_agtype('"hello"::text'), "hello")

    def test_number(self):
        self.assertEqual(parse_agtype("42"), 42)


class TestBuildQueryOrderByAliasRewrite(unittest.TestCase):
    """DAT-564: AGE resolves ORDER BY names only as in-scope variables, never
    against the RETURN projection, so ORDER BY <alias> raises
    'could not find rte for <alias>' (apache/age #801, #2388).  The query
    builder must rewrite ORDER BY alias references to their source
    expressions; every rewritten form below was verified live against
    PostgreSQL 17.12 + AGE 1.6.0."""

    def test_aliased_aggregate_is_rewritten(self):
        # exact DAT-564 repro shape
        names, q = build_query("MATCH (n) RETURN count(n) AS cnt ORDER BY cnt LIMIT 5")
        self.assertEqual(names, ["cnt"])
        self.assertEqual(q, "MATCH (n) RETURN count(n) AS cnt ORDER BY (count(n)) LIMIT 5")

    def test_aliased_aggregate_desc(self):
        _, q = build_query("MATCH (n) RETURN count(*) AS cnt ORDER BY cnt DESC")
        self.assertEqual(q, "MATCH (n) RETURN count(*) AS cnt ORDER BY (count(*)) DESC")

    def test_aliased_property_is_rewritten(self):
        names, q = build_query("MATCH (n) RETURN n.id AS nid ORDER BY nid LIMIT 10")
        self.assertEqual(names, ["nid"])
        self.assertEqual(q, "MATCH (n) RETURN n.id AS nid ORDER BY n.id LIMIT 10")

    def test_vertex_alias_property_access(self):
        # apache/age #2388 shape: RETURN n AS person ORDER BY person.name
        _, q = build_query("MATCH (n) RETURN n AS person ORDER BY person.name LIMIT 3")
        self.assertEqual(q, "MATCH (n) RETURN n AS person ORDER BY n.name LIMIT 3")

    def test_multi_key_order_by(self):
        _, q = build_query(
            "MATCH (n) RETURN n.label AS lbl, count(*) AS cnt "
            "ORDER BY lbl, cnt DESC LIMIT 10"
        )
        self.assertEqual(
            q,
            "MATCH (n) RETURN n.label AS lbl, count(*) AS cnt "
            "ORDER BY n.label, (count(*)) DESC LIMIT 10",
        )

    def test_no_order_by_is_unchanged(self):
        _, q = build_query("MATCH (n) RETURN count(n) AS cnt")
        self.assertEqual(q, "MATCH (n) RETURN count(n) AS cnt")

    def test_alias_inside_string_literal_is_not_rewritten(self):
        _, q = build_query("MATCH (n) RETURN n AS v ORDER BY 'cnt' LIMIT 2")
        self.assertEqual(q, "MATCH (n) RETURN n AS v ORDER BY 'cnt' LIMIT 2")

    def test_trailing_semicolon_stripped(self):
        _, q = build_query("MATCH (n) RETURN count(n) AS cnt ORDER BY cnt;")
        self.assertEqual(q, "MATCH (n) RETURN count(n) AS cnt ORDER BY (count(n))")


class TestSplitTopLevel(unittest.TestCase):
    def test_nested_brackets(self):
        self.assertEqual(split_top_level("a, b[1,2], c"), ["a", "b[1,2]", "c"])


if __name__ == "__main__":
    unittest.main()
