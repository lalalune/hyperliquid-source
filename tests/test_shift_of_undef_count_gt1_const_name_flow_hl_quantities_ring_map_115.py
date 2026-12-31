import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import const_name_flow_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402

MODULES = (const_name_flow_115, hl_quantities_ring_map_115)


def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.cf = m.zf = m.sf = m.pf = False
    m.of = True  # stale/invented value a multi-bit shift must not keep
    m.memory = None
    m.intercepts = dict()
    return m


def step(mod, m, op, count, value=0x4000000000000000):
    m.regs[0] = value
    m.regs[3] = 0x8000000000000000
    row = mod.Insn(0x1000, 3, op, a=("r", 0), b=("i", count), width=8, target=count)
    m.step(row)


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    def test_multi_bit_shift_poisons_of_and_condition_halts(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "shl", 2)
            self.assertIsNone(m.of, mod.__name__)
            # condition() indexes its table by code >> 1 (raw x86 cc):
            # 0/1 -> of, 12/13 -> sf != of, 14/15 -> zf or sf != of.
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt):
                    m.condition(code)
            # Raw cc 6 (jbe: cf or zf) does not read OF.
            self.assertIsInstance(m.condition(6), bool)

    def test_multi_bit_rotate_and_shld_poison_of(self):
        m = machine(hl_quantities_ring_map_115)
        step(hl_quantities_ring_map_115, m, "rol", 2)
        self.assertIsNone(m.of)
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "shld", 2)
            self.assertIsNone(m.of, (mod.__name__, "shld"))

    def test_multi_bit_rcl_poisons_of(self):
        m = machine(const_name_flow_115)
        step(const_name_flow_115, m, "rcl", 2)
        self.assertIsNone(m.of)

    def test_all_of_reading_conditions_halt_while_of_undefined(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "shr", 2)
            self.assertIsNone(m.of, mod.__name__)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt):
                    m.condition(code)

    def test_count_one_defines_of_and_count_zero_preserves_it(self):
        for mod in MODULES:
            m = machine(mod)
            m.of = False
            step(mod, m, "shl", 1)
            self.assertIs(m.of, True, mod.__name__)
            m = machine(mod)
            step(mod, m, "shl", 0)
            self.assertIs(m.of, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
