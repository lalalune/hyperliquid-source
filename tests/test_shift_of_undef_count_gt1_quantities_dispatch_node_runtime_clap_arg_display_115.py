"""OF is undefined after a shift/rotate with masked count > 1 (Intel SDM).

Both tools invented OF=False via set_logic after multi-bit shl/shr/sar and
kept a stale OF after multi-bit rol/ror and shld/shrd, so an OF-reading
condition (or pushf, where modelled) consumed an invented/stale value.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import node_runtime_clap_arg_display_115 as clap  # noqa: E402
import quantities_dispatch115 as qd  # noqa: E402

MODULES = [(qd, True), (clap, False)]  # (module, pushf modelled)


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
        for mod, _ in MODULES:
            for op in ("shl", "shr", "sar"):
                self.assertIsNone(run(mod, op, 2).of, (mod.__name__, op))

    def test_multi_bit_rotate_and_shld_shrd_poison_of(self):
        for mod, _ in MODULES:
            for op in ("rol", "ror", "shld", "shrd"):
                self.assertIsNone(run(mod, op, 3).of, (mod.__name__, op))

    def test_of_condition_halts_after_multi_bit_shift(self):
        for mod, _ in MODULES:
            m = run(mod, "shl", 2)
            for code in (0, 1, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)

    def test_pushf_halts_after_multi_bit_shift(self):
        for mod, pushf in MODULES:
            if not pushf:
                continue
            m = run(mod, "shl", 2)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(mod.Insn(0x1000, 1, "pushf", width=8))

    def test_count_one_of_stays_defined(self):
        for mod, _ in MODULES:
            self.assertIs(run(mod, "sar", 1, value=0x8000000000000000).of, False)
            self.assertIsInstance(run(mod, "shl", 1).of, bool)

    def test_count_zero_preserves_of(self):
        for mod, _ in MODULES:
            self.assertIs(run(mod, "shl", 0).of, True)


if __name__ == "__main__":
    unittest.main()
