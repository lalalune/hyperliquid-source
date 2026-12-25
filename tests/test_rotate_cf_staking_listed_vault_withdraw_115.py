import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_listed_set115  # noqa: E402
import vault_withdraw_gate_115  # noqa: E402


class RotateFlagTests(unittest.TestCase):
    def run_op(self, module, op, value, count, width=4, via_cl=False):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.regs[0] = value
        machine.regs[module.RCX] = count
        machine.cf = machine.of = None
        b = ("r", module.RCX) if via_cl else ("i", count)
        row = types.SimpleNamespace(op=op, width=width, a=("r", 0), b=b, next=0)
        machine.step(row)
        return machine

    def test_ror_sets_cf_and_of(self):
        for module in (staking_listed_set115, vault_withdraw_gate_115):
            machine = self.run_op(module, "ror", 0x00000001, 1)
            self.assertEqual(machine.regs[0], 0x80000000)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.of)
            # Count is masked to 31, not to the operand width: ror by 20.
            machine = self.run_op(module, "ror", 0x00100000, 20)
            self.assertEqual(machine.regs[0], 0x00000001)
            self.assertFalse(machine.cf)

    def test_rol_by_cl_uses_cl_and_sets_cf(self):
        machine = self.run_op(staking_listed_set115, "rol", 0x40000000, 2, via_cl=True)
        self.assertEqual(machine.regs[0], 0x00000001)
        self.assertTrue(machine.cf)
        machine = self.run_op(staking_listed_set115, "rol", 0x80000000, 1)
        self.assertEqual(machine.regs[0], 0x00000001)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)

    def test_count_zero_leaves_flags(self):
        for module, op in ((staking_listed_set115, "rol"), (vault_withdraw_gate_115, "ror")):
            machine = module.Machine.__new__(module.Machine)
            machine.regs = [0] * 16
            machine.regs[0] = 0x80000000
            machine.cf = machine.of = True
            row = types.SimpleNamespace(op=op, width=4, a=("r", 0), b=("i", 0), next=0)
            machine.step(row)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.of)
            self.assertEqual(machine.regs[0], 0x80000000)


if __name__ == "__main__":
    unittest.main()
