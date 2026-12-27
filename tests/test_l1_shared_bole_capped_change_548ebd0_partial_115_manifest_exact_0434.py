"""Regression: test_l1_shared_bole_capped_change_548ebd0_partial_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_l1_shared_bole_capped_change_548ebd0_partial_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'compare.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/l1/Cargo.toml', 'probe/l1/src/bole/mod.rs', 'probe/l1/src/bole/user_state.rs', 'probe/l1/src/lib.rs']", src)
if __name__ == "__main__":
    unittest.main()
