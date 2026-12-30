"""Regression: research/work-items/RE-001-register-encryption-builtins-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-register-encryption-builtins-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'excerpts/cipher-jmp-61d1ef0.objdump.txt', 'excerpts/endswith-61d1390.objdump.txt', 'excerpts/fe-cipher-accessor-5fefc90.objdump.txt', 'excerpts/fe-cipher-d0-5ff0010.objdump.txt', 'excerpts/fe-cipher-d2-5fefb70.objdump.txt', 'excerpts/fe-cipher-matches-5fefc80.objdump.txt', 'excerpts/fe-enc-accessor-5fefcb0.objdump.txt', 'excerpts/fe-enc-d0-5ff0060.objdump.txt', 'excerpts/fe-enc-d2-5fefbc0.objdump.txt', 'excerpts/fe-enc-matches-5fefca0.objdump.txt', 'excerpts/host-5ff88c0.objdump.txt', 'excerpts/host-cold-5ff844a.objdump.txt', 'excerpts/invoke-cipher-5ff7120.objdump.txt', 'excerpts/invoke-e0-5ff6a00.objdump.txt', 'excerpts/invoke-e_-5ff6d60.objdump.txt', 'excerpts/libcb-dispose-5ff7900.objdump.txt', 'excerpts/mgr-cipher-5fefab0.objdump.txt', 'excerpts/mgr-e0-5fefa80.objdump.txt', 'excerpts/mgr-e_-5fefa50.objdump.txt', 'excerpts/once-a-5ffa710.objdump.txt', 'excerpts/once-b-5ffba10.objdump.txt', 'excerpts/register-5ff8260.objdump.txt', 'excerpts/string-ctor-5ff0300.objdump.txt', 'excerpts/string-range-5fefd80.objdump.txt', 'excerpts/thunk-5ff9c50.objdump.txt', 'excerpts/vec-grow-5ff7420.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
