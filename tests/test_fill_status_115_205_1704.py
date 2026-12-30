"""Regression: test_fill_status_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fill_status_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/l1/src/fills.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/perp_meta.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot_meta.rs', 'harness/status.rs', 'offline.log', 'rebuild_match.py', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
