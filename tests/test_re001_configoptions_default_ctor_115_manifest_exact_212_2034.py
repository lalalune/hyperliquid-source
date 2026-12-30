"""Regression: research/work-items/RE-001-configoptions-default-ctor-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-configoptions-default-ctor-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'addcipher-5ffabd0.objdump.txt', 'asstring-61c8370.objdump.txt', 'bbtopen-611fb10.objdump.txt', 'callers.tsv', 'census.py', 'ctor-60bb890.objdump.txt', 'dtor-5e33fb0.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'getmutable-60a1d60.objdump.txt', 'landing-60bb856.objdump.txt', 'mutableeq-60a2080.objdump.txt', 'newinstance-61f9400.objdump.txt', 'persist-60d4a00.objdump.txt', 'persist-copy-60d2820.objdump.txt', 'read-5e34160.objdump.txt', 'records.json', 'relocations.txt', 'setoptions-5d8ea70.objdump.txt', 'setoptions-helper-60c4550.objdump.txt', 'verify.py', 'write-5e34010.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
