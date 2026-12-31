"""Regression: test_l1map_rmp_visitors_2_115 must pin the exact manifest entry list."""
import ast
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name("test_l1map_rmp_visitors_2_115.py")
EXPECTED = ["README.md", "bodies.bin", "census.json", "harness/Cargo.lock",
            "harness/Cargo.toml", "harness/b/Cargo.toml", "harness/b/src/main.rs",
            "harness/l/Cargo.toml", "harness/l/src/action_variants.rs",
            "harness/l/src/agents.rs", "harness/l/src/book.rs", "harness/l/src/bridge.rs",
            "harness/l/src/exch.rs", "harness/l/src/lib.rs", "harness/l/src/maps.rs",
            "harness/l/src/misc.rs", "harness/l/src/oracle_hip3.rs",
            "harness/l/src/prealloc.rs", "harness/l/src/records.rs", "harness/l/src/small.rs",
            "harness/l/src/spot_evm.rs", "harness/l/src/trackers.rs", "harness/l/src/votes.rs",
            "harness/u/Cargo.toml", "harness/u/src/lib.rs", "offline.log", "plan.json",
            "visitors.py"]


class ExactManifestEntriesTests(unittest.TestCase):
    def test_expected_manifest_entries_exact(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        found = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "EXPECTED_MANIFEST_ENTRIES" for t in node.targets
            ):
                found = ast.literal_eval(node.value)
        self.assertIsNotNone(found, "EXPECTED_MANIFEST_ENTRIES not defined")
        self.assertEqual(sorted(found), sorted(EXPECTED))
        self.assertEqual(len(found), len(set(found)), "no duplicate entries")

    def test_manifest_test_references_expected_entries(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("EXPECTED_MANIFEST_ENTRIES", src)
        self.assertIn('sorted(line.split(None, 1)[1].strip().lstrip("*")', src)


if __name__ == "__main__":
    unittest.main()
