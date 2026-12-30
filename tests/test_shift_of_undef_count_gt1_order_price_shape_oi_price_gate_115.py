"""OF is defined only for a masked shift/rotate count of 1 (Intel SDM).

order_price_shape_115 and oi_price_gate_115 invented OF=False via set_logic
after multi-bit shl/shr/sar and kept a stale OF after multi-bit
rol/ror(/rcl/rcr) and shld/shrd, so a following jo/jno/jl/jge/jle/jg read an
invented/stale value. The fix poisons OF to None on masked count > 1 and
halts OF-reading conditions while OF is None. Count 1 keeps the defined OF
(including SAR OF=False) and count 0 preserves flags.
"""

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_price_gate_115 as oi  # noqa: E402
import order_price_shape_115 as ops  # noqa: E402

MODULES = (ops, oi)
OF_CODES = (0, 1, 12, 13, 14, 15)  # jo, jno, jl, jge, jle, jg


def machine(mod):
    return mod.Machine(None)


def step(mod, m, op, count, value=0x4000000000000000, width=8):
    m.regs[0] = value
    m.step(mod.Insn(0, 1, op, ("r", 0), ("i", count), width=width))
    return m


class ShiftOfUndefCountGt1Test(unittest.TestCase):
    def test_multi_bit_shift_poisons_of(self):
        for mod in MODULES:
            for op in ("shl", "shr", "sar"):
                m = machine(mod)
                m.of = True
                step(mod, m, op, 2)
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_multi_bit_rotate_poisons_of(self):
        for mod in MODULES:
            ops_list = ("rol", "ror", "rcl", "rcr") if mod is oi else ("rol", "ror")
            for op in ops_list:
                m = machine(mod)
                m.of = True
                step(mod, m, op, 3)
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_multi_bit_shld_shrd_poisons_of(self):
        for mod in MODULES:
            for op in ("shld", "shrd"):
                m = machine(mod)
                m.of = True
                m.regs[0] = 0x4000000000000000
                m.regs[3] = 1
                m.step(mod.Insn(0, 1, op, ("r", 0), ("r", 3), width=8, target=2))
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_of_condition_halts_while_of_undefined(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "shl", 2)
            for code in OF_CODES:
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)
            # Non-OF conditions still answer.
            self.assertIsInstance(m.condition(2), bool)  # jb
            self.assertIsInstance(m.condition(4), bool)  # je

    def test_count_one_and_zero_unchanged(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "sar", 1, value=0x8000000000000000)
            self.assertIs(m.of, False)  # SAR count 1 defines OF=False
            m = machine(mod)
            step(mod, m, "shr", 1, value=0x8000000000000000)
            self.assertIs(m.of, True)  # SHR count 1 OF = original MSB
            m = machine(mod)
            m.of = True
            step(mod, m, "shl", 0)
            self.assertIs(m.of, True)  # count 0 preserves flags
            self.assertTrue(m.condition(0))  # jo reads the preserved OF


if __name__ == "__main__":
    unittest.main()
