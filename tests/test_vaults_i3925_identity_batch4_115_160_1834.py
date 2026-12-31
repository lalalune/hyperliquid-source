"""Regression: test_vaults_i3925_identity_batch4_115 must pin the exact manifest entry list."""
import ast
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name("test_vaults_i3925_identity_batch4_115.py")
EXPECTED = ["README.md", "bodies.bin", "census.py", "harness/Cargo.lock", "harness/Cargo.toml",
            "harness/base/Cargo.toml", "harness/base/src/lib.rs", "harness/bin/Cargo.toml",
            "harness/bin/src/main.rs", "harness/eq/Cargo.toml", "harness/eq/src/lib.rs",
            "offline.log", "windows.json"]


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
