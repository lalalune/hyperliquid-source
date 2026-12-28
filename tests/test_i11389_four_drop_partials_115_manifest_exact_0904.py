"""Regression: test_i11389_four_drop_partials_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11389_four_drop_partials_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'offline.log', 'records.json', 'src/allocator.rs', 'src/codec.rs', 'src/evm.rs', 'src/h2conn.rs', 'src/signed7702.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
