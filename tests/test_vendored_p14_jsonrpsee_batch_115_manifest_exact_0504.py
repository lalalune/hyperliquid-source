"""Regression: test_vendored_p14_jsonrpsee_batch_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_vendored_p14_jsonrpsee_batch_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness-b/Cargo.lock', 'harness-b/Cargo.toml', 'harness-b/src/main.rs', 'harness-c/Cargo.lock', 'harness-c/Cargo.toml', 'harness-c/src/lib.rs', 'harness-c/src/main.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'packet.py', 'plan.json', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
