#!/usr/bin/env python3
"""TZCNT undefined flags in funding premium / funding rate (#115).

Pinned funding-premium body 0x3ed2180 uses f3 0f bc d3 tzcnt edx, ebx
at 0x3ed21d5 and the funding-rate body 0x3ed2810 uses the same bytes
at 0x3ed2865. TZCNT defines only CF (set iff the source is zero) and
ZF (set iff the count is zero); OF, SF, AF and PF are undefined
(Intel SDM). Both interpreters left OF/SF/PF holding the previous
instruction's values, so a later jo/js/jp/jl/setcc/cmov silently
consumed stale flags as if they were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115 as premium  # noqa: E402
import funding_rate115 as rate  # noqa: E402

MODULES = (premium, rate)
TZCNT_EDX_EBX = bytes.fromhex("f30fbcd3")  # pinned bytes, both bodies
UNDEF = ("of", "sf", "af", "pf")


def run_tzcnt(mod, source):
    machine = mod.Machine(None)
    machine.regs[mod.RBX] = source
    for flag in UNDEF + ("cf", "zf"):
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: TZCNT_EDX_EBX.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class TzcntUndefFlags(unittest.TestCase):
    def test_count_cf_zf_and_undef_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x8000)
            self.assertEqual(m.regs[mod.RDX], 15, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_zero_source_count32_cf_set_undef_poisoned_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0)
            self.assertEqual(m.regs[mod.RDX], 32, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_undef_flag_conditions_halt_cf_zf_conditions_work_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x8000)
            self.assertFalse(m.condition(2), mod.__name__)  # jb: CF defined
            self.assertTrue(m.condition(3), mod.__name__)   # jae
            self.assertFalse(m.condition(4), mod.__name__)  # je: ZF defined
            self.assertTrue(m.condition(5), mod.__name__)   # jne
            for code in (0, 8, 10, 12, 14):  # jo/js/jp/jl/jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_sets_on_undef_sf_halts_setb_on_defined_cf_works_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x8000)
            row = mod.decode(
                lambda va, n: bytes.fromhex("0f92c0").ljust(16, b"\x90")[:n],
                0x1000)  # setb al: CF defined, must not halt
            m.step(row)
            self.assertEqual(m.regs[mod.RAX] & 0xFF, 0, mod.__name__)
            row = mod.decode(
                lambda va, n: bytes.fromhex("0f98c0").ljust(16, b"\x90")[:n],
                0x1000)  # sets al: SF undefined, must halt
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(row)


if __name__ == "__main__":
    unittest.main()
