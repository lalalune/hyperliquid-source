"""Extent-mismatch rows are requested rows, reported unqualified.

tools/byte_progress.load_coverage puts comparison_mode="extent-mismatch"
rows under "extent_mismatches" (relocation_qualified False), not "windows".
window_coverage.unqualified must include them instead of claiming coverage
does not list the requested rows.
"""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from window_coverage import unqualified


class ExtentMismatchTest(unittest.TestCase):
    def test_extent_mismatch_row_is_unqualified_not_missing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "research").mkdir()
            (root / "tools").mkdir()
            (root / "research/components.json").write_text(
                json.dumps({"components": []}), encoding="utf-8")
            fake = types.ModuleType("byte_progress")
            fake.load_coverage = lambda root, path, components: {
                "windows": [{"id": "ok", "relocation_qualified": True}],
                "extent_mismatches": [
                    {"id": "mismatch", "relocation_qualified": False}],
            }
            previous = sys.modules.get("byte_progress")
            sys.modules["byte_progress"] = fake
            try:
                result = unqualified(
                    root, {"evidence_sha256": {}},
                    [{"id": "ok"},
                     {"id": "mismatch", "comparison_mode": "extent-mismatch"}])
            finally:
                if previous is None:
                    sys.modules.pop("byte_progress", None)
                else:
                    sys.modules["byte_progress"] = previous
            self.assertEqual(result, ["mismatch"])


if __name__ == "__main__":
    unittest.main()
