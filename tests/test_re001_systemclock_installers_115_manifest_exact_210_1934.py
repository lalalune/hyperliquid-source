"""Regression: research/work-items/RE-001-systemclock-installers-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-systemclock-installers-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'accessor-5fcf430.objdump.txt', 'append-6099ce0.objdump.txt', 'callers.tsv', 'census.py', 'default-init-5fd20d0.objdump.txt', 'emu-ctor-6029390.objdump.txt', 'entry_install_1.txt', 'entry_install_2.txt', 'entry_install_3.txt', 'export_excerpts.py', 'factory-60297a0.objdump.txt', 'frames.txt', 'gen_records.py', 'grow-6099790.objdump.txt', 'insert-5fd24c0.objdump.txt', 'invoker-composite-5fcf450.objdump.txt', 'invoker-mockenv-5fcd5b0.objdump.txt', 'invoker-timeemu-5fcd550.objdump.txt', 'landing-602934c.objdump.txt', 'lastuse-5d35070.objdump.txt', 'node-dtor-5fcc700.objdump.txt', 'records.json', 'reg-sysclocks-5fd27c0.objdump.txt', 'relocations.txt', 'verify.py', 'vtable_install_1.txt', 'vtable_install_2.txt', 'vtable_install_3.txt', 'vtable_install_4.txt', 'vtable_install_5.txt']", src)
if __name__ == "__main__":
    unittest.main()
