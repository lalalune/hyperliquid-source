"""Regression: test_vendored_p14_rmp_enum_entry_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_vendored_p14_rmp_enum_entry_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'broadcaster.rs', 'keep.rs', 'offline.log', 'packet.py', 'plan.json', 'records.json']", src)

if __name__ == "__main__":
    unittest.main()
