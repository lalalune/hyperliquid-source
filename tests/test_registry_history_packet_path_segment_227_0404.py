"""registry-history-packet-path-segment: regression test (seri227)."""
import ast
import unittest
from pathlib import Path
from types import SimpleNamespace

TARGET = Path(__file__).resolve().parents[1] / "tests/registry_history.py"


def load(ns):
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TARGET), "exec"), ns)
    return ns


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.ns = load({"packet_files": SimpleNamespace(
            replaced=lambda row: {}, previous=lambda row: row,
            measure=lambda row: {"relocation_qualified": True})})
        self.window = {"id": "w",
                       "evidence": "research/work-items/foo/bar/records.json"}

    def test_well_formed_packet(self):
        window = {"id": "w", "evidence": "research/work-items/foo/records.json"}
        self.assertEqual(self.ns["packet_row"](self, window, "foo")["id"], "w")

    def test_packet_with_slash_rejected(self):
        # "foo/bar" is not a packet name; it must not match a row whose
        # evidence merely sits under that nested path.
        with self.assertRaises(AssertionError):
            self.ns["packet_row"](self, self.window, "foo/bar")
        with self.assertRaises(AssertionError):
            self.ns["renamed_row"](self, self.window, "..")


if __name__ == "__main__":
    unittest.main()
