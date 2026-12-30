"""Regression: research/work-items/RE-001-objectlibrary-registry-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-objectlibrary-registry-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'cb-d0-5fefd00.objdump.txt', 'cb-d1-5fefc70.objdump.txt', 'cb-destroy-5fefd50.objdump.txt', 'cb-dispose-5ff7900.objdump.txt', 'cb-getdeleter-5feff70.objdump.txt', 'census.py', 'count-61f8700.objdump.txt', 'default-init-5fd20d0.objdump.txt', 'elem-match-61f8280.objdump.txt', 'export_excerpts.py', 'find-or-insert-5fd1da0.objdump.txt', 'find-or-insert-cold-5fd1ffa.objdump.txt', 'frames.txt', 'gen_records.py', 'getter-61f8b60.objdump.txt', 'insert-5fd24c0.objdump.txt', 'map-destroy-5ff7820.objdump.txt', 'node-clock-d0-5fcd7f0.objdump.txt', 'node-clock-d2-5fcc6b0.objdump.txt', 'node-clock-fwd2-5fcc7c0.objdump.txt', 'node-clock-fwd3-5fcc7d0.objdump.txt', 'node-env-d0-5fcd840.objdump.txt', 'node-env-d2-5fcc700.objdump.txt', 'node-env-fwd2-5fcc7e0.objdump.txt', 'node-env-fwd3-5fcc7f0.objdump.txt', 'node-envptr-d0-5fcc830.objdump.txt', 'node-envptr-d1-5fcc6a0.objdump.txt', 'pattern-accessor-61f8120.objdump.txt', 'pattern-d0-5ff2150.objdump.txt', 'pattern-d2-5ff2030.objdump.txt', 'pattern-match-61f8670.objdump.txt', 'records.json', 'register-5fd27c0.objdump.txt', 'rehash-5fd1c60.objdump.txt', 'relocations.txt', 'str-match-61f8430.objdump.txt', 'vector-insert-5fd17c0.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
