"""Regression: test_agy_bridge_bvs_callees_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_bridge_bvs_callees_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/jem/src/lib.rs', 'harness/mid/Cargo.toml', 'harness/mid/src/lib.rs', 'harness/src/main.rs', 'harness/u2/Cargo.toml', 'harness/u2/src/lib.rs', 'placed.bin', 'rebuilt.bin', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
