import unittest

from app import parse_agtype, return_columns, split_top_level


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


class TestSplitTopLevel(unittest.TestCase):
    def test_nested_brackets(self):
        self.assertEqual(split_top_level("a, b[1,2], c"), ["a", "b[1,2]", "c"])


if __name__ == "__main__":
    unittest.main()
