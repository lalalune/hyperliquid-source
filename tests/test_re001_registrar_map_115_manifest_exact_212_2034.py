"""Regression: research/work-items/RE-001-registrar-map-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-registrar-map-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'ctor-61f91b0.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'map-dtor-620a500.objdump.txt', 'records.json', 'relocations.txt', 'static-init-620b470.objdump.txt', 'string-assign-5f204e0.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
