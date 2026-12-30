"""Regression: research/work-items/RE-001-entry-count-field-getters-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-entry-count-field-getters-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'count_0x5eeb150.objdump', 'export_excerpts.py', 'field_0x5eeb1a0.objdump', 'field_0x5eeb1c0.objdump', 'frames.txt', 'guarded_0x5eeb1e0.objdump', 'preserved/tests/test_entry_count_field_getters_115.py', 'preserved/tools/entry_count_field_getters_115.py', 'records.json', 'relocations.txt', 'signed_0x5eeb180.objdump', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
