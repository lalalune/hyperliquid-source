"""Tests for the sorted-glob consolidation in tools/node115_lu_bintableinit_caller_walk_10rsp_locksub_4sites.py.

Filesystem enumeration (glob/rglob/iterdir/listdir) returns entries in
filesystem-dependent order. The tool now routes every eligible
enumeration through _sorted_paths so scans are reproducible. The helper
is loaded by AST extraction so the test does not execute the tool's
module-level verifier setup.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_walk_10rsp_locksub_4sites.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_sorted_paths":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_sorted_paths"]
    raise AssertionError("_sorted_paths helper not found in " + str(TOOL))


class SortedPathsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sorted_paths = staticmethod(load_helper())

    def test_unsorted_input_is_sorted(self):
        self.assertEqual(
            self.sorted_paths(["b/records.json", "a/records.json", "c/records.json"]),
            ["a/records.json", "b/records.json", "c/records.json"],
        )

    def test_order_is_deterministic_regardless_of_input_order(self):
        forward = ["a", "b", "c", "d"]
        self.assertEqual(self.sorted_paths(forward),
                         self.sorted_paths(list(reversed(forward))))

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.sorted_paths(["a", "b"]), ["a", "b"])
        self.assertEqual(self.sorted_paths([]), [])
        self.assertEqual(self.sorted_paths(["only"]), ["only"])
        self.assertEqual(self.sorted_paths(["b", "a", "b"]), ["a", "b", "b"])

    def test_generator_input_like_iterdir(self):
        entries = (pathlib.Path(name) for name in ["z.txt", "a.txt", "m.txt"])
        self.assertEqual(self.sorted_paths(entries),
                         [pathlib.Path("a.txt"), pathlib.Path("m.txt"), pathlib.Path("z.txt")])

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_sorted_paths("), 2)


if __name__ == "__main__":
    unittest.main()
