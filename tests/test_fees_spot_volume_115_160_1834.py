"""Regression: test_fees_spot_volume_115 must pin the exact manifest entry lists."""
import ast
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name("test_fees_spot_volume_115.py")
EXPECTED_BUILT = ["README.md", "bodies.bin", "build.sh", "compiled.py", "harness/Cargo.lock",
                  "harness/Cargo.toml", "harness/l1/src/ledger.rs", "harness/l1/src/main.rs",
                  "harness/l1/src/outcomes.rs", "harness/l1/src/qtys/impl_ntl.rs",
                  "harness/l1/src/qtys/impl_wei.rs", "harness/l1/src/qtys/mod.rs",
                  "harness/l1/src/spot.rs", "harness/l1/src/spot_meta.rs",
                  "harness/outside/Cargo.toml", "harness/outside/src/lib.rs",
                  "offline.log", "plan.json", "records.json"]
EXPECTED_FILLED = ["README.md", "comparison.json", "offline.log", "packet.json", "placed.bin",
                   "previous.json", "rebuild.py", "windows.json", "witnesses.json"]


def _const(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == name for t in node.targets
        ):
            return ast.literal_eval(node.value)
    return None


class ExactManifestEntriesTests(unittest.TestCase):
    def test_expected_manifest_entries_exact(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        built = _const(tree, "EXPECTED_BUILT_MANIFEST_ENTRIES")
        filled = _const(tree, "EXPECTED_FILLED_MANIFEST_ENTRIES")
        self.assertIsNotNone(built, "EXPECTED_BUILT_MANIFEST_ENTRIES not defined")
        self.assertIsNotNone(filled, "EXPECTED_FILLED_MANIFEST_ENTRIES not defined")
        self.assertEqual(sorted(built), sorted(EXPECTED_BUILT))
        self.assertEqual(sorted(filled), sorted(EXPECTED_FILLED))
        self.assertEqual(len(built), len(set(built)), "no duplicate built entries")
        self.assertEqual(len(filled), len(set(filled)), "no duplicate filled entries")

    def test_manifest_test_references_expected_entries(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("EXPECTED_BUILT_MANIFEST_ENTRIES", src)
        self.assertIn("EXPECTED_FILLED_MANIFEST_ENTRIES", src)
        self.assertIn('sorted(line.split(None, 1)[1].strip().lstrip("*")', src)


if __name__ == "__main__":
    unittest.main()
