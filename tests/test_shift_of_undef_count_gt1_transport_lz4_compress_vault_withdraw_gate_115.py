import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_compress_115  # noqa: E402
import vault_withdraw_gate_115  # noqa: E402

MODULES = (transport_lz4_compress_115, vault_withdraw_gate_115)
PUSHF_MODULES = (transport_lz4_compress_115,)


class FakeMemory:
    def write(self, addr, width, value):
        pass

    def read(self, addr, width):
        return 0


def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16
    m.xmm = [0] * 16
    m.cf = m.zf = m.sf = m.pf = False
    m.of = True  # stale/invented value a multi-bit shift must not keep
    m.memory = FakeMemory()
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
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "rol", 2)
            self.assertIsNone(m.of, (mod.__name__, "rol"))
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

    def test_pushf_halts_while_of_undefined(self):
        for mod in PUSHF_MODULES:
            m = machine(mod)
            step(mod, m, "shl", 2)
            self.assertIsNone(m.of, mod.__name__)
            with self.assertRaises(mod.Halt):
                step(mod, m, "pushf", 0)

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
