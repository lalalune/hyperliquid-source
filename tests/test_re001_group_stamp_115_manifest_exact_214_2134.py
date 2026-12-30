"""Regression: research/work-items/RE-001-group-stamp-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-group-stamp-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'caller_0x5f6c5a0.objdump', 'census.py', 'export_excerpts.py', 'frames.txt', 'maximum_0x5f6c540.objdump', 'predicate_0x5f6c4e0.objdump', 'preserved/tests/test_group_stamp_115.py', 'preserved/tools/group_stamp_115.py', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
