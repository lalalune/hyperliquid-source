"""Regression: test_action_wire_oracle_update_clone_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_oracle_update_clone_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'callers.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/src/lib.rs', 'offline.log', 'records.json', 'specs.json', 'variant.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
