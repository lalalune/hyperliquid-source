"""OF is undefined after a shift/rotate with masked count > 1 (Intel SDM).

Both tools invented OF=False via set_logic after multi-bit shl/sal/shr/sar
and kept a stale OF after multi-bit rol/ror/rcl/rcr and shld/shrd, so an
OF-reading condition (or pushf) consumed an invented/stale value.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import quantities_price_map_115 as qpm  # noqa: E402
import ripemd160_precompile_115 as ripe  # noqa: E402

MODULES = [qpm, ripe]


def machine(mod):
    m = mod.Machine(None)
    m.regs[mod.RSP] = mod.STACK_TOP - 0x100
    return m


def run(mod, op, count, value=0x4000000000000000, width=8):
    m = machine(mod)
    m.regs[mod.RAX] = value
    m.regs[mod.RBX] = 0x1234
    m.of = True
    if op in ("shld", "shrd"):
        row = mod.Insn(0x1000, 4, op, ("r", mod.RAX), ("r", mod.RBX), width, target=count)
    else:
        row = mod.Insn(0x1000, 4, op, ("r", mod.RAX), ("i", count), width)
    m.step(row)
    return m


class ShiftOfUndefCountGt1(unittest.TestCase):
    def test_multi_bit_shift_poisons_of(self):
        for mod in MODULES:
            for op in ("shl", "sal", "shr", "sar"):
                self.assertIsNone(run(mod, op, 2).of, (mod.__name__, op))

    def test_multi_bit_rotate_and_shld_shrd_poison_of(self):
        for mod in MODULES:
            for op in ("rol", "ror", "rcl", "rcr", "shld", "shrd"):
                self.assertIsNone(run(mod, op, 3).of, (mod.__name__, op))

    def test_of_condition_halts_after_multi_bit_shift(self):
        for mod in MODULES:
            m = run(mod, "shl", 2)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)

    def test_pushf_halts_after_multi_bit_shift(self):
        for mod in MODULES:
            m = run(mod, "shl", 2)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(mod.Insn(0x1000, 1, "pushf", width=8))

    def test_count_one_of_stays_defined(self):
        for mod in MODULES:
            self.assertIsInstance(run(mod, "shl", 1).of, bool)
            self.assertIsInstance(run(mod, "rol", 1).of, bool)

    def test_count_zero_preserves_of(self):
        for mod in MODULES:
            self.assertIs(run(mod, "shl", 0).of, True)


if __name__ == "__main__":
    unittest.main()
