"""Regression: test_node_artifact_votes_ctor_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_artifact_votes_ctor_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'control.py', 'harness/artifacts/Cargo.lock', 'harness/artifacts/Cargo.toml', 'harness/artifacts/b/Cargo.toml', 'harness/artifacts/b/src/main.rs', 'harness/artifacts/l/Cargo.toml', 'harness/artifacts/l/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
