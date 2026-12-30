"""Regression: research/work-items/RE-001-objectregistry-second-mutex-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-objectregistry-second-mutex-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'add-library-61f8dc0.objdump.txt', 'big-method-5ff88c0.objdump.txt', 'callers.tsv', 'census.py', 'clone-61f9400.objdump.txt', 'ctor-61f91b0.objdump.txt', 'destroy-helper-60d5170.objdump.txt', 'destroy-sites.tsv', 'disp-hits.tsv', 'dispose-61f8760.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'lock-sites.tsv', 'lock70-5f44c80.objdump.txt', 'lock70-5f44db0.objdump.txt', 'lock70-606a450.objdump.txt', 'lock70-606a650.objdump.txt', 'lock70-606a900.objdump.txt', 'marked-fdes.txt', 'records.json', 'relocations.txt', 'ttl-register-62069f0.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
