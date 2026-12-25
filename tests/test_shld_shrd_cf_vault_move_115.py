import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_move_115  # noqa: E402


def run(op, a, b, count):
    machine = vault_move_115.Machine(None)
    machine.regs[0] = a
    machine.regs[2] = b
    machine.regs[1] = count  # CL for the 0x0fa5/0x0fad forms
    machine.cf = machine.of = None  # stale flags cannot pass by accident
    form = {"op": op, "size": 64, "len": 4, "reg": 2, "rm": ("r", 0),
            "imm": count, "rex": 8, "rep": False, "f2": False, "p66": False}
    machine.fetch = lambda va: form
    machine.step(0)
    return machine


class ShldShrdCfTests(unittest.TestCase):
    def test_shld_shrd_set_cf_to_last_bit_out(self):
        # (op, a, b, count, cf, of-or-None-if-unchecked)
        cases = [
            (0x0FA4, 1 << 63, 0, 1, True, True),    # shld imm8
            (0x0FA4, 1 << 62, 0, 1, False, True),
            (0x0FA5, 0xC000000000000000, 0, 2, True, None),  # shld by CL
            (0x0FAC, 1, 0, 1, True, False),          # shrd imm8
            (0x0FAC, (1 << 63) | 1, 0, 1, True, True),
            (0x0FAD, 3, 0, 2, True, None),          # shrd by CL
            (0x0FAD, 4, 0, 2, False, None),
        ]
        for op, a, b, count, cf, of in cases:
            with self.subTest(op=op, a=a, count=count):
                machine = run(op, a, b, count)
                self.assertEqual(machine.cf, cf)
                self.assertEqual(machine.cond(2, 0), cf)  # jb reads CF
                if of is not None:
                    self.assertEqual(machine.of, of)

    def test_count_zero_leaves_flags(self):
        for op in (0x0FA4, 0x0FA5, 0x0FAC, 0x0FAD):
            with self.subTest(op=op):
                machine = run(op, 1 << 63, 0, 0)
                self.assertIsNone(machine.cf)
                self.assertIsNone(machine.of)
                self.assertEqual(machine.regs[0], 1 << 63)


if __name__ == "__main__":
    unittest.main()
