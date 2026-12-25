import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import ripemd160_precompile_115  # noqa: E402
import re004_action_dispatch_115  # noqa: E402

MODULES = (ripemd160_precompile_115, re004_action_dispatch_115)


class CmovNotTakenTests(unittest.TestCase):
    def machine(self, module):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.xmm = [0] * 16
        machine.cf = machine.of = machine.zf = machine.sf = machine.pf = False
        return machine

    def row(self, width, cc):
        return types.SimpleNamespace(op="cmov", width=width, a=("r", 0), b=("r", 1), target=0, next=0, va=0, cc=cc)

    def test_not_taken_32bit_cmov_leaves_destination_untouched(self):
        for module in MODULES:
            machine = self.machine(module)
            machine.regs[0] = 0xDEADBEEF_12345678
            machine.regs[1] = 0xFFFFFFFF_FFFFFFFE
            machine.zf = False
            machine.step(self.row(4, 4))  # cmove, not taken
            self.assertEqual(machine.regs[0], 0xDEADBEEF_12345678)
            machine.zf = True
            machine.step(self.row(4, 4))  # taken: zero-extended dword
            self.assertEqual(machine.regs[0], 0xFFFFFFFE)

    def test_64bit_cmov_taken_and_not_taken(self):
        for module in MODULES:
            machine = self.machine(module)
            machine.regs[0] = 0xDEADBEEF_12345678
            machine.regs[1] = 0x1122334455667788
            machine.zf = True
            machine.step(self.row(8, 5))  # cmovne, not taken
            self.assertEqual(machine.regs[0], 0xDEADBEEF_12345678)
            machine.zf = False
            machine.step(self.row(8, 5))
            self.assertEqual(machine.regs[0], 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
