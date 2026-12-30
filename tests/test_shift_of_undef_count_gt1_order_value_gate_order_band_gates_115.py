"""OF is defined only for a masked shift/rotate count of 1 (Intel SDM).

order_band_gates_115 invented OF=False (set_logic) after multi-bit
shl/shr/sar and kept a stale OF after multi-bit rol/ror/rcl/rcr and
shld/shrd; order_value_gate_115 already poisoned OF to None in shift()
but condition() read it unguarded, so jno answered True and jl/jge
compared SF against None. Both must treat OF as undefined for count > 1:
poison it and refuse/unknown any condition that reads it. Count 1 keeps
the defined OF and count 0 preserves flags.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import order_band_gates_115 as obg
import order_value_gate_115 as ovg


def band_machine():
    return obg.Machine(None)


def band_step(m, op, count, value=0x4000000000000000, width=8):
    m.regs[0] = value
    m.regs[1] = 0x8000000000000000
    m.step(obg.Insn(0x1000, 4, op, ("r", 0), ("i", count), width=width))
    return m


class OrderBandGatesOfTest(unittest.TestCase):
    def test_multi_bit_shift_poisons_of_and_condition_halts(self):
        for op in ("shl", "shr", "sar"):
            m = band_machine()
            m.of = True
            band_step(m, op, 2)
            self.assertIsNone(m.of, op)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(obg.Halt, msg=(op, code)):
                    m.condition(code)

    def test_multi_bit_rotate_and_shld_shrd_poison_of(self):
        for op in ("rol", "ror", "rcl", "rcr", "shld", "shrd"):
            m = band_machine()
            m.of = True
            if op in ("shld", "shrd"):
                m.regs[0] = 0x4000000000000000
                m.regs[1] = 0x8000000000000000
                m.step(obg.Insn(0x1000, 4, op, ("r", 0), ("r", 1), width=8, target=2))
            else:
                band_step(m, op, 2)
            self.assertIsNone(m.of, op)
            with self.assertRaises(obg.Halt, msg=op):
                m.condition(0)

    def test_count_one_and_zero_unchanged(self):
        m = band_machine()
        band_step(m, "sar", 1, value=0x8000000000000000)
        self.assertIs(m.of, False)  # SAR count 1: OF defined as 0
        self.assertIs(m.condition(1), True)
        m = band_machine()
        m.of = True
        band_step(m, "shl", 0)
        self.assertIs(m.of, True)  # count 0 preserves flags
        self.assertIs(m.condition(0), True)


class OrderValueGateOfTest(unittest.TestCase):
    def machine(self):
        return ovg.Machine(None, 0, 1)

    def test_multi_bit_shift_condition_unknown(self):
        m = self.machine()
        result = m.shift(ovg.const(0x4000000000000000), 4, 2, 64)  # shl by 2
        self.assertEqual(result.v, 0)
        self.assertIsNone(m.flags[3])
        for code in (0, 1, 12, 13, 14, 15):
            self.assertIsNone(m.condition(code), code)
        # Non-OF conditions still answer.
        self.assertIs(m.condition(4), True)   # je: result is zero
        self.assertIs(m.condition(2), True)   # jb: CF is the last bit out

    def test_count_one_and_zero_unchanged(self):
        m = self.machine()
        m.shift(ovg.const(0x4000000000000000), 4, 1, 64)
        self.assertIs(m.flags[3], True)  # OF = MSB(result) xor CF = 1 xor 0
        self.assertIs(m.condition(0), True)
        m = self.machine()
        m.flags = [False, False, False, True, True]
        m.shift(ovg.const(7), 4, 0, 64)
        self.assertIs(m.flags[3], True)  # count 0 preserves flags
        self.assertIs(m.condition(0), True)


if __name__ == "__main__":
    unittest.main()
