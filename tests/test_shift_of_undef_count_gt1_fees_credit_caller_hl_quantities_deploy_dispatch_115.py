"""OF is undefined after a shift/rotate with masked count > 1 (Intel SDM).

Both #115 interpreters invented OF=False after a multi-bit SHL/SHR/SAR
(via set_logic) and left OF stale after a multi-bit ROL/ROR or SHLD/SHRD.
They must poison OF to None and halt on an OF-reading condition, while
count-1 definitions, count-0 preservation and cmp restoration stay intact.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import fees_credit_caller_115 as fees  # noqa: E402
import hl_quantities_deploy_dispatch_115 as hlq  # noqa: E402

MODULES = (fees, hlq)


def machine(mod):
    m = mod.Machine(None)
    m.regs[mod.RAX] = 0x8000000000000001
    m.regs[mod.RBX] = 0x1234
    m.of = True
    return m


def step(mod, m, op, count=None):
    if op in ("shld", "shrd"):
        row = mod.Insn(0x1000, 4, op, ("r", mod.RAX), ("r", mod.RBX), 8, target=count)
    elif op == "cmp":
        row = mod.Insn(0x1000, 4, op, ("r", mod.RAX), ("i", 0), 8)
    else:
        row = mod.Insn(0x1000, 4, op, ("r", mod.RAX), ("i", count), 8)
    return m.step(row)


class ShiftOfUndefined(unittest.TestCase):
    def test_multi_bit_shift_poisons_of(self):
        for mod in MODULES:
            for op in ("shl", "shr", "sar"):
                m = machine(mod)
                step(mod, m, op, 3)
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_multi_bit_rotate_poisons_of(self):
        for mod in MODULES:
            for op in ("rol", "ror"):
                m = machine(mod)
                step(mod, m, op, 5)
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_multi_bit_shld_shrd_poisons_of(self):
        for mod in MODULES:
            for op in ("shld", "shrd"):
                m = machine(mod)
                step(mod, m, op, 4)
                self.assertIsNone(m.of, (mod.__name__, op))

    def test_of_reading_condition_halts(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "shl", 3)
            for code in (0, 1, 12, 13, 14, 15):  # jo/jno/jl/jge/jle/jg
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)
            self.assertIn(m.condition(2), (True, False))  # je reads ZF only

    def test_count_one_zero_and_cmp(self):
        for mod in MODULES:
            m = machine(mod)
            step(mod, m, "shr", 1)
            self.assertIs(m.of, True, mod.__name__)  # sign bit shifted out
            m = machine(mod)
            step(mod, m, "shl", 0)
            self.assertIs(m.of, True, mod.__name__)  # count 0 preserves flags
            m = machine(mod)
            step(mod, m, "rol", 0)
            self.assertIs(m.of, True, mod.__name__)
            m = machine(mod)
            step(mod, m, "shl", 3)
            self.assertIsNone(m.of, mod.__name__)
            step(mod, m, "cmp")
            self.assertIsInstance(m.of, bool, mod.__name__)


if __name__ == "__main__":
    unittest.main()
