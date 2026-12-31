"""Regression: test_node_runtime_visor_state_save_thread_115 must pin the exact manifest entry list."""
import ast
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name("test_node_runtime_visor_state_save_thread_115.py")
EXPECTED = ["../../../tests/test_node_runtime_visor_state_save_thread_115.py",
            "README.md", "build.sh", "compiled.json", "controls.py", "offline.log",
            "probe/Cargo.lock", "probe/Cargo.toml", "probe/base/Cargo.toml",
            "probe/base/src/lib.rs", "probe/hl/Cargo.toml", "probe/hl/src/main.rs",
            "probe/node/Cargo.toml", "probe/node/src/lib.rs", "probe/node/src/node.rs",
            "rebuild.py", "rebuilt.bin", "records.json"]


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
