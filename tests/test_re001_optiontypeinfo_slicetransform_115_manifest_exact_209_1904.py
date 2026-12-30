"""Regression: research/work-items/RE-001-optiontypeinfo-slicetransform-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-optiontypeinfo-slicetransform-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'builder-6083a90.objdump.txt', 'callers.tsv', 'census.py', 'export_excerpts.py', 'find-61c9d70.objdump.txt', 'frames.txt', 'gen_records.py', 'host-61ca3d0.objdump.txt', 'init-61ccfa0.objdump.txt', 'invoker-60809e0.objdump.txt', 'manager-607d190.objdump.txt', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
