"""Regression: test_consensus_i3926_signing_admit_timer_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_consensus_i3926_signing_admit_timer_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'consensus_signing_admit.rs', 'consensus_timer.rs', 'offline.log', 'packed_time_alt.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
