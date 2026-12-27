"""Tests for the sorted-glob consolidation in tools/node115_lu_bintableinit_caller_walk_120rsp_4sites.py.

Filesystem enumeration (glob/rglob/iterdir/listdir) returns entries in
filesystem-dependent order. The tool now routes every eligible
enumeration through _sorted_paths so scans are reproducible.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_walk_120rsp_4sites.py'


def load_tool():
    spec = importlib.util.spec_from_file_location('node115_lu_bintableinit_caller_walk_120rsp_4sites', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SortedPathsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = load_tool()

    def test_unsorted_input_is_sorted(self):
        self.assertEqual(
            self.tool._sorted_paths(["b/records.json", "a/records.json", "c/records.json"]),
            ["a/records.json", "b/records.json", "c/records.json"],
        )

    def test_order_is_deterministic_regardless_of_input_order(self):
        forward = ["a", "b", "c", "d"]
        self.assertEqual(self.tool._sorted_paths(forward),
                         self.tool._sorted_paths(list(reversed(forward))))

    def test_positive_controls_unchanged(self):
        # Already-sorted, empty, single and duplicate inputs keep the
        # exact same entries; only order is normalised.
        self.assertEqual(self.tool._sorted_paths(["a", "b"]), ["a", "b"])
        self.assertEqual(self.tool._sorted_paths([]), [])
        self.assertEqual(self.tool._sorted_paths(["only"]), ["only"])
        self.assertEqual(self.tool._sorted_paths(["b", "a", "b"]), ["a", "b", "b"])

    def test_generator_input_like_iterdir(self):
        entries = (pathlib.Path(name) for name in ["z.txt", "a.txt", "m.txt"])
        self.assertEqual(self.tool._sorted_paths(entries),
                         [pathlib.Path("a.txt"), pathlib.Path("m.txt"), pathlib.Path("z.txt")])

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        # One helper definition plus one wrap per eligible site.
        self.assertEqual(source.count("_sorted_paths("), 2)


if __name__ == "__main__":
    unittest.main()
