"""The LU prior-range collectors read the shapes that committed records use.

Records store an FDE size, a window count or a per-category tally under the
keys that elsewhere hold ranges. None of those is a range claim, so none may
count as a skipped prior; a malformed range still must.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULE = "An integer here is an FDE size, not a range claim."


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem + "_shapes", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PriorRangeShapes(unittest.TestCase):
    def test_sizes_and_counts_are_not_skipped_ranges(self):
        tools = [p for p in sorted((ROOT / "tools").glob("node115_l*.py"))
                 if RULE in p.read_text(encoding="utf-8")]
        self.assertGreaterEqual(len(tools), 44)
        record = {"windows": [{"fde_range": 885, "range": "0x1000..0x1010"}],
                  "a": {"windows": 242}, "b": {"windows": {"equal": 306, "skipped": 5}},
                  "c": {"exhibits": ["mg_entry", "mg_scalar"]}}
        for path in tools:
            with self.subTest(tool=path.name):
                tool = load(path)
                out, skipped = [], []
                tool.collect_ranges(record, out, skipped)
                self.assertEqual(([tuple(r) for r in out], skipped), ([(0x1000, 0x1010)], []))
                for bad in ("0x1010..0x1000", None, True):
                    out, skipped = [], []
                    tool.collect_ranges({"windows": [{"fde_range": bad}]}, out, skipped)
                    self.assertEqual((out, skipped), ([], [("fde_range", "bad-range")]), bad)


if __name__ == "__main__":
    unittest.main()
