"""registered-owner-bool-as-int: regression test (seri227)."""
import ast
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "tests/registered_owner.py"


def load(ns):
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TARGET), "exec"), ns)
    return ns


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.owner = load({})["owner"]
        self.windows = [{"id": "w", "start": 1, "end": 2,
                         "target_body_sha256": "x"}]

    def test_well_formed_window(self):
        self.assertEqual(self.owner(self.windows, 1, 2)["id"], "w")

    def test_bool_and_float_window_rejected(self):
        for start, end in ((True, 2), (1.0, 2.0)):
            with self.assertRaises(AssertionError):
                self.owner(self.windows, start, end)


if __name__ == "__main__":
    unittest.main()
