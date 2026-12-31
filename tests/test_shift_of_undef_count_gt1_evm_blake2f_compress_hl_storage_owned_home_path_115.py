"""OF is defined only for a masked shift/rotate count of 1 (Intel SDM).

Multi-bit shl/shr/sar, rol/ror and shld/shrd must poison OF to None in
both tools, and an OF-reading condition must halt while OF is None,
instead of consuming the False set_logic invented or a stale value.
Count 1 keeps the defined OF; count 0 preserves flags.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_blake2f_compress115 as A  # noqa: E402
import hl_storage_owned_home_path_115 as B  # noqa: E402

MODS = (A, B)


class _StubImage:
    def relative(self):
        return {}


def machine(mod):
    m = mod.Machine(_StubImage())
    m.regs[mod.RAX] = 0x4000000000000000
    m.regs[mod.RBX] = 0x8000000000000000
    m.of = True
    return m


def step(mod, m, op, count):
    m.regs[mod.RCX] = count
    row = mod.Insn(0x1000, 3, op, ("r", mod.RAX), ("i", count), width=8,
                   target=count)
    if op in ("shld", "shrd"):
        row.b = ("r", mod.RBX)
    return m.step(row)


class ShiftOfUndefCountGt1(unittest.TestCase):
    def test_multi_bit_shift_poisons_of(self):
        for mod in MODS:
            for op in ("shl", "shr", "sar"):
                m = machine(mod)
                step(mod, m, op, 2)
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_multi_bit_rotate_poisons_of(self):
        for mod in MODS:
            for op in ("rol", "ror"):
                m = machine(mod)
                step(mod, m, op, 2)
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_multi_bit_shld_shrd_poisons_of(self):
        for mod in MODS:
            for op in ("shld", "shrd"):
                m = machine(mod)
                step(mod, m, op, 2)
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_of_condition_halts_when_poisoned(self):
        for mod in MODS:
            m = machine(mod)
            step(mod, m, "shl", 2)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)

    def test_count_one_of_defined(self):
        for mod in MODS:
            m = machine(mod)
            step(mod, m, "sar", 1)
            self.assertIs(m.of, False, mod.__name__)
            m = machine(mod)
            step(mod, m, "shl", 1)
            self.assertIsInstance(m.of, bool, mod.__name__)

    def test_count_zero_preserves_of(self):
        for mod in MODS:
            m = machine(mod)
            step(mod, m, "shl", 0)
            self.assertIs(m.of, True, mod.__name__)
            m = machine(mod)
            step(mod, m, "rol", 0)
            self.assertIs(m.of, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
