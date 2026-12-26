"""Regression: test_action_dispatch_l1map_fold_3bee3a0_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_dispatch_l1map_fold_3bee3a0_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'body.bin', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'offline.log', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
