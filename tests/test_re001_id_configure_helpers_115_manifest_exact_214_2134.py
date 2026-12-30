"""Regression: research/work-items/RE-001-id-configure-helpers-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-id-configure-helpers-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'export_excerpts.py', 'fn-5d5b300-map-clear.objdump.txt', 'fn-6097110-configure-slot9.objdump.txt', 'fn-6097150-configure-slot9-entry.objdump.txt', 'fn-6098510-delimiter-prestep.objdump.txt', 'fn-6099e70-set-equals.objdump.txt', 'fn-609a1b0-map-find.objdump.txt', 'fn-609a2f0-map-erase.objdump.txt', 'fn-609a410-id-configure-helper.objdump.txt', 'fn-609bcb0-per-entry-apply.objdump.txt', 'fn-609c8c0-map-copy-apply.objdump.txt', 'fn-609d0e0-slot9.objdump.txt', 'fn-609e2d0-nullchecked-slot9-entry.objdump.txt', 'fn-60c1190-map-parse.objdump.txt', 'fn-61cf670-status-ctor.objdump.txt', 'frames.txt', 'gen_records.py', 'literals.tsv', 'map-clear-count.txt', 'records.json', 'slot9-vtables.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
