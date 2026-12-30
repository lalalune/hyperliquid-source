"""Regression: research/work-items/RE-001-owner-tail-phases-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-owner-tail-phases-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'caller_big_window.txt', 'caller_small.txt', 'callers.tsv', 'census.py', 'elem_ctor.txt', 'export_excerpts.py', 'frames.txt', 'once_helper.txt', 'once_pred.txt', 'owner.txt', 'prologue_helper.txt', 'records.json', 'relocations.txt', 'slot15.txt', 'small_dispose.txt', 'small_install.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
