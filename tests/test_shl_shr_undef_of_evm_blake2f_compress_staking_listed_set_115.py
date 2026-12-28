#!/usr/bin/env python3
"""SHL/SHR undefined OF (count > 1) in evm-blake2f-compress / staking-listed-set (#115).

Both pinned bodies shift by 2 (blake2f COMPRESS 0x5c38870: 48 c1 e2 02
shl rdx,2 at 0x5c38997; staking-listed-set INSERT 0x148aae0: 48 c1 e1 02
shl rcx,2 at 0x148ab2e). Intel SDM: OF is defined only for 1-bit shifts
and undefined for counts greater than 1. Both standalone Machine
evaluators invented OF=False (via set_logic) after multi-bit shifts, so
a later jo/jl/jle/jg silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_blake2f_compress115 as blake  # noqa: E402
import staking_listed_set115 as listed  # noqa: E402

MODULES = (blake, listed)


def machine(mod, rax=0x4000_0000_0000_0000):
    m = object.__new__(mod.Machine)  # register-only steps need no image
    m.regs = [0] * 16
    m.cf = m.zf = m.sf = m.pf = False
    m.regs[mod.RAX] = rax
    m.of = True  # stale value a multi-bit shift must not preserve/invent
    return m


def shift(mod, op, count):
    return mod.Insn(0x1000, 4, op, ("r", mod.RAX), ("i", count), 8)


class ShlShrUndefOf(unittest.TestCase):
    def test_shl_count2_poisons_of_keeps_cf(self):
        for mod in MODULES:
            m = machine(mod)
            m.step(shift(mod, "shl", 2))  # 0x4000.. << 2: CF=1, result 0
            self.assertIsNone(m.of, mod.__name__)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)

    def test_shr_count2_poisons_of_keeps_cf(self):
        for mod in MODULES:
            m = machine(mod, rax=0b110)
            m.step(shift(mod, "shr", 2))  # result 1, CF=1 (bit1 out last)
            self.assertIsNone(m.of, mod.__name__)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertEqual(m.regs[mod.RAX], 1, mod.__name__)

    def test_count1_of_still_defined(self):
        for mod in MODULES:
            m = machine(mod, rax=0x8000_0000_0000_0000)
            m.step(shift(mod, "shr", 1))  # OF = original MSB = 1
            self.assertIs(m.of, True, mod.__name__)
            m = machine(mod, rax=0x4000_0000_0000_0000)
            m.step(shift(mod, "shl", 1))  # result MSB=1, CF=0 -> OF=1
            self.assertIs(m.of, True, mod.__name__)

    def test_jcc_reading_undefined_of_halts(self):
        for mod in MODULES:
            for cc in (0, 1, 12, 13, 14, 15):  # jo/jno/jl/jge/jle/jg
                m = machine(mod)
                m.step(shift(mod, "shl", 2))
                jcc = mod.Insn(0x2000, 2, "jcc", cc=cc, target=0x3000)
                with self.assertRaises(mod.Halt, msg=(mod.__name__, cc)):
                    m.step(jcc)

    def test_jb_je_still_use_defined_flags_and_cmp_restores(self):
        for mod in MODULES:
            m = machine(mod)
            m.step(shift(mod, "shl", 2))  # cf=1, zf=1, of poisoned
            for cc in (2, 4):  # jb, je
                jcc = mod.Insn(0x2000, 2, "jcc", cc=cc, target=0x3000)
                self.assertEqual(m.step(jcc), 0x3000, (mod.__name__, cc))
            cmp_row = mod.Insn(0x2000, 3, "cmp", ("r", mod.RAX),
                               ("r", mod.RAX), 8)
            m.step(cmp_row)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
