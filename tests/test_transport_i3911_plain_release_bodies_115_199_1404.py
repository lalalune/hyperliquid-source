"""Regression: test_transport_i3911_plain_release_bodies_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_i3911_plain_release_bodies_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.py', 'cases.json', 'compiled/channels.json', 'compiled/greeting.json', 'compiled/peer.json', 'compiled/polls.json', 'offline.log', 'placed.bin', 'records.json', 'register.py', 'rows.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
