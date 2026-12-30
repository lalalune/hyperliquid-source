"""Regression: research/work-items/RE-001-composite-env-wrapper-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-composite-env-wrapper-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'accessor-5fcf430.objdump.txt', 'append-6099ce0.objdump.txt', 'basedtor-5fcf4d0.objdump.txt', 'builder-5fd7360.objdump.txt', 'callers.tsv', 'cb-destroy-6025b90.objdump.txt', 'cb-dispose-6025950.objdump.txt', 'census.py', 'export_excerpts.py', 'frames.txt', 'fwd-45-5fd4e80.objdump.txt', 'fwd-46-5fd4ed0.objdump.txt', 'fwd-47-5fd4ef0.objdump.txt', 'fwd-48-5fd4f10.objdump.txt', 'fwd-49-5fd4f30.objdump.txt', 'fwd-50-5fd4f70.objdump.txt', 'fwd-51-5fd4f90.objdump.txt', 'fwd-52-5fd4f50.objdump.txt', 'fwd-59-5fd4fb0.objdump.txt', 'fwd-63-5fd5000.objdump.txt', 'fwd-64-5fd5020.objdump.txt', 'fwd-65-5fd5040.objdump.txt', 'fwd-66-5fd5090.objdump.txt', 'fwd-67-5fd50b0.objdump.txt', 'fwd-68-5fd50f0.objdump.txt', 'fwd-69-5fd50d0.objdump.txt', 'fwd-71-5fd51d0.objdump.txt', 'fwd-79-5fd5140.objdump.txt', 'fwd-80-5fd5190.objdump.txt', 'fwd-81-5fd51b0.objdump.txt', 'gen_records.py', 'grow-6099790.objdump.txt', 'helper-5fcf390.objdump.txt', 'holder-init-5fe2860.objdump.txt', 'install-5fceb20.objdump.txt', 'invoker-composite-5fcf450.objdump.txt', 'node-slot2-5fcc7e0.objdump.txt', 'records.json', 'relocations.txt', 'string-init-5fd5cc0.objdump.txt', 'verify.py', 'wrapper-d0-5fd7510.objdump.txt', 'wrapper-d2-5fd72d0.objdump.txt', 'wslot12-5fd5e00.objdump.txt', 'wslot14-5fd4e60.objdump.txt', 'wslot16-5fd6240.objdump.txt', 'wslot17-5fd4e70.objdump.txt', 'wslot5-5fd7560.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
