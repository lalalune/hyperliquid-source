"""Regression: research/work-items/RE-002-i11391-llvm-knob-pairs/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11391-llvm-knob-pairs/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'knob-census.json', 'knob-pairs.json', 'knob_build.sh', 'knob_census.py', 'knob_compare.py', 'knob_wrapper.sh', 'offline.log', 'verify.py', 'wrapper-pairs.json', 'wrapper_build.sh', 'wrapper_compare.py']", src)
if __name__ == "__main__":
    unittest.main()
