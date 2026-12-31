import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import consensus_round_floor_115  # noqa: E402

MODULES = (book_insert_ring_115, consensus_round_floor_115)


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
            with self.assertRaises(mod.Halt):
                m.condition(0)
            with self.assertRaises(mod.Halt):
                m.condition(12)

    def test_multi_bit_rotate_and_shld_poison_of(self):
        # book_insert_ring decodes no rol/ror; consensus_round_floor does.
        m = machine(consensus_round_floor_115)
        step(consensus_round_floor_115, m, "rol", 2)
        self.assertIsNone(m.of)
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "shld", 2)
            self.assertIsNone(m.of, (mod.__name__, "shld"))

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
