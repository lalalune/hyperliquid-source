"""Regression: test_delegations_reply_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_delegations_reply_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-012-i3929-delegations-reply/README.md', 'research/work-items/RE-012-i3929-delegations-reply/check.py', 'research/work-items/RE-012-i3929-delegations-reply/offline.log', 'research/work-items/RE-012-i3929-delegations-reply/vectors.tsv']", src)
if __name__ == "__main__":
    unittest.main()
