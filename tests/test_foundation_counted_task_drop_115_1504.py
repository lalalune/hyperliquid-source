"""Regression: test_foundation_counted_task_drop_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_counted_task_drop_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['./README.md', './bodies.bin', './callers.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/share-generics.sh', './harness/src/main.rs', './offline.log', './packet.json', './rebuild.py', './records.json', './up/Cargo.toml', './up/src/lib.rs']", src)
if __name__ == "__main__":
    unittest.main()
