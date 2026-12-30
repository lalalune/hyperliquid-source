"""Regression: research/work-items/RE-001-objectregistry-lifecycle-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-objectregistry-lifecycle-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'add-library-61f8dc0.objdump.txt', 'add-library-landingpads-61f8d12.objdump.txt', 'callers.tsv', 'cb-d0-61f8140.objdump.txt', 'cb-d1-61f8130.objdump.txt', 'cb-destroy-61f8170.objdump.txt', 'cb-dispose-61f8760.objdump.txt', 'cb-getdeleter-61f8180.objdump.txt', 'census.py', 'clone-61f9400.objdump.txt', 'clone-landingpad-61f93c6.objdump.txt', 'ctor-landingpad-61f913e.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'getter-landingpad-61f9278.objdump.txt', 'lockguard-61f814e.objdump.txt', 'rec-destroy-61f81d0.objdump.txt', 'records.json', 'reg-ctor-61f91b0.objdump.txt', 'reg-getter-61f92b0.objdump.txt', 'registrar-init-620b470.objdump.txt', 'relocations.txt', 'ttl-register-62069f0.objdump.txt', 'vec-insert-5ff7960.objdump.txt', 'vec-sp-destroy-61f89e0.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
