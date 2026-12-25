import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

TOOLS = (oi_cap_predicate_115, oi_fold_scale_115)


def run(tool, op, width, value, count, cf=False, of=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = value
    machine.cf, machine.of = cf, of
    machine.step(tool.Insn(0, 3, op, ("r", tool.RBX), ("i", count), width=width))
    return machine


class ShiftFlagTests(unittest.TestCase):
    def check(self, op, width, value, count, result, cf, of=None):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__, op=op, width=width,
                              value=value, count=count):
                machine = run(tool, op, width, value, count)
                mask = (1 << (8 * width)) - 1
                self.assertEqual(machine.regs[tool.RBX] & mask, result)
                self.assertEqual(machine.cf, cf)
                if of is not None:
                    self.assertEqual(machine.of, of)

    def test_shl_carry_and_overflow_count_one(self):
        # CF = last bit shifted out; OF = MSB(result) xor CF for count 1.
        self.check("shl", 1, 0x81, 1, 0x02, True, True)
        self.check("shl", 1, 0x40, 1, 0x80, False, True)
        self.check("shl", 1, 0x01, 1, 0x02, False, False)
        self.check("shl", 8, 1 << 63, 1, 0, True, True)
        self.check("shl", 4, 0x80000000, 1, 0, True, True)

    def test_shr_carry_and_overflow_count_one(self):
        # CF = last bit shifted out; OF = MSB(original) for count 1.
        self.check("shr", 1, 0x81, 1, 0x40, True, True)
        self.check("shr", 1, 0x01, 1, 0x00, True, False)
        self.check("shr", 8, 0x8000000000000001, 1, 0x4000000000000000,
                   True, True)

    def test_sar_carry_and_overflow_count_one(self):
        # CF = last bit shifted out; OF = 0 for count 1.
        self.check("sar", 1, 0x81, 1, 0xC0, True, False)
        self.check("sar", 1, 0x02, 1, 0x01, False, False)
        self.check("sar", 2, 0x8001, 1, 0xC000, True, False)

    def test_carry_for_counts_above_one(self):
        self.check("shl", 1, 0xC0, 2, 0x00, True)
        self.check("shl", 1, 0x80, 2, 0x00, False)
        self.check("shr", 1, 0x03, 2, 0x00, True)
        self.check("shr", 1, 0x01, 2, 0x00, False)
        self.check("sar", 1, 0xFE, 2, 0xFF, True)
        self.check("sar", 1, 0xF8, 3, 0xFF, False)

    def test_count_at_and_beyond_width(self):
        self.check("shl", 1, 0xFF, 8, 0x00, True)
        self.check("shl", 1, 0xFF, 9, 0x00, False)
        self.check("shr", 1, 0xFF, 8, 0x00, True)
        self.check("shr", 1, 0xFF, 9, 0x00, False)
        self.check("sar", 1, 0x80, 9, 0xFF, True)
        self.check("sar", 1, 0x7F, 9, 0x00, False)

    def test_count_zero_preserves_flags(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "shl", 1, 0x81, 0, cf=True, of=True)
                self.assertEqual(machine.regs[tool.RBX] & 0xFF, 0x81)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)

    def test_rol_where_decoded(self):
        for tool in TOOLS:
            if "rol" not in tool.SHIFTS.values():
                continue
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "rol", 1, 0x81, 1)
                self.assertEqual(machine.regs[tool.RBX] & 0xFF, 0x03)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)


if __name__ == "__main__":
    unittest.main()
