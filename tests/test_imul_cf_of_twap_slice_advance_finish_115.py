import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_slice_115  # noqa: E402
import twap_advance_115  # noqa: E402
import twap_finish_115  # noqa: E402

MODULES = (twap_slice_115, twap_advance_115, twap_finish_115)


class ImulFlagTests(unittest.TestCase):
    def run_op(self, module, op, dest, source, target=0, width=4):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.regs[0] = dest
        machine.cf = machine.of = None
        row = types.SimpleNamespace(op=op, width=width, a=("r", 0), b=("i", source), target=target, next=0)
        machine.step(row)
        return machine

    def test_imul2_overflow_sets_cf_of(self):
        for module in MODULES:
            # 0x10000 * 0x10000 = 2**32 does not fit signed 32-bit.
            machine = self.run_op(module, "imul2", 0x00010000, 0x00010000)
            self.assertEqual(machine.regs[0], 0)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.of)
            # -2 * 3 = -6 fits, so CF/OF clear (not stale).
            machine = self.run_op(module, "imul2", 0xFFFFFFFE, 3)
            self.assertEqual(machine.regs[0], 0xFFFFFFFA)
            self.assertFalse(machine.cf)
            self.assertFalse(machine.of)

    def test_imul3_overflow_sets_cf_of(self):
        for module in MODULES:
            # source 0x40000000 * immediate 4 = 2**32, truncated to 0.
            machine = self.run_op(module, "imul3", 0, 0x40000000, target=4)
            self.assertEqual(machine.regs[0], 0)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.of)
            # source -1 * immediate -1 = 1 fits.
            machine = self.run_op(module, "imul3", 0, 0xFFFFFFFF, target=-1)
            self.assertEqual(machine.regs[0], 1)
            self.assertFalse(machine.cf)
            self.assertFalse(machine.of)


if __name__ == "__main__":
    unittest.main()
