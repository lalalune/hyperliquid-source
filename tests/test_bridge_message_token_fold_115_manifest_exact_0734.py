"""Regression: test_bridge_message_token_fold_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_bridge_message_token_fold_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'callers.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/probe.rs', 'offline.log', 'README.md', 'records.json', 'specs.json', 'variant.py', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
