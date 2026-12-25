import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_signer_front_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402


class ShiftFlagTests(unittest.TestCase):
    def run_shift(self, module, op, value, count, width=4):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.regs[0] = value
        machine.cf = machine.of = None
        machine.intercepts = {}
        row = types.SimpleNamespace(op=op, width=width, a=("r", 0), b=("i", count), next=0, va=0)
        machine.step(row)
        return machine

    def test_shift_sets_cf_to_last_bit_out_and_of_for_count_one(self):
        for module in (consensus_signer_front_115, node115_consensus_timeout_flow):
            cases = [
                ("shl", 0x80000000, 1, 4, True, True),
                ("shl", 0x40000000, 1, 4, False, True),
                ("shr", 0x00000001, 1, 4, True, False),
                ("shr", 0x80000001, 1, 4, True, True),
                ("sar", 0x80000001, 1, 4, True, False),
                ("sar", 0xFFFFFFFF, 31, 4, True, False),
                ("shl", 0xFF, 31, 1, False, False),
                ("shr", 0xFF, 9, 1, False, False),
                ("sar", 0x80, 9, 1, True, False),
            ]
            for op, value, count, width, cf, of in cases:
                with self.subTest(module=module.__name__, op=op, value=value, count=count):
                    machine = self.run_shift(module, op, value, count, width)
                    self.assertEqual(machine.cf, cf)
                    if count == 1:
                        self.assertEqual(machine.of, of)

    def test_count_zero_leaves_flags(self):
        for module in (consensus_signer_front_115, node115_consensus_timeout_flow):
            machine = module.Machine.__new__(module.Machine)
            machine.regs = [0] * 16
            machine.regs[0] = 0x80000000
            machine.cf = machine.of = True
            machine.intercepts = {}
            row = types.SimpleNamespace(op="shl", width=4, a=("r", 0), b=("i", 0), next=0, va=0)
            machine.step(row)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.of)
            self.assertEqual(machine.regs[0], 0x80000000)


if __name__ == "__main__":
    unittest.main()
