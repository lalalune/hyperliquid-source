#!/usr/bin/env python3
"""BT undefined flags in const-name-flow / bole-index-writer (#115).

BT occurs in the named bodies of both tools
(const_name_flow_115 ENDCHK 0x1775dd0: 48 0f a3 fe bt rsi, rdi at
0x1775e5b, QUOTED 0x1777080: 4c 0f a3 c7 at 0x17770cc, document
0x17771b0: 49 0f a3 fd at 0x17771f7; bole_index_writer_115 REFRESH
0x369a480: 48 0f a3 c1 bt rcx, rax at 0x369a8bb and 0x369acf5).
BT defines only CF (the tested bit); OF, SF, AF, ZF and PF are
undefined (Intel SDM). Both interpreters set CF and left the other
flags holding the previous instruction's values, so a later
je/js/jl/setcc/cmov (or lahf in const-name-flow) silently consumed
stale state as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bole_index_writer_115 as bole  # noqa: E402
import const_name_flow_115 as const  # noqa: E402

MODULES = (const, bole)
BT_RCX_RAX = bytes.fromhex("480fa3c1")  # pinned bole-index-writer bytes
UNDEF = ("of", "sf", "af", "zf", "pf")


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def run_bt(mod, value, index):
    machine = mod.Machine(None)
    machine.regs[mod.RCX] = value
    machine.regs[mod.RAX] = index
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    for flag in UNDEF + ("cf",):
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: BT_RCX_RAX.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class BtUndefFlags(unittest.TestCase):
    def test_cf_defined_undef_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_bt(mod, 0x10, 4)
            self.assertTrue(m.cf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_bt(mod, 0x10, 3)
            self.assertFalse(m.cf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_undef_flag_conditions_halt_cf_condition_works_both(self):
        for mod in MODULES:
            m = run_bt(mod, 0x10, 4)
            self.assertTrue(m.condition(2), mod.__name__)   # jb: CF defined
            self.assertFalse(m.condition(3), mod.__name__)  # jae
            for code in (0, 4, 6, 8, 10, 12, 14):  # jo/je/jbe/js/jp/jl/jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_sete_on_undef_zf_halts_both(self):
        for mod in MODULES:
            m = run_bt(mod, 0x10, 4)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "0f94c0")  # sete al reads ZF

    def test_lahf_on_undef_flags_halts_const(self):
        m = run_bt(const, 0x10, 4)
        with self.assertRaises(const.Halt):
            step(const, m, "9f")  # lahf reads SF/ZF/PF/CF

    def test_lahf_on_undef_af_only_halts_const(self):
        # Isolate AF: every other LAHF flag defined, AF poisoned.
        m = const.Machine(None)
        m.sf = m.zf = m.pf = m.cf = False
        m.af = None
        with self.assertRaises(const.Halt):
            step(const, m, "9f")  # lahf reads AF as bit 4

    def test_sahf_defines_af_and_lahf_emits_it_const(self):
        m = run_bt(const, 0x10, 4)
        m.regs[const.RAX] = 0x10 << 8  # AH: only AF set
        step(const, m, "9e")  # sahf loads SF/ZF/AF/PF/CF from AH
        self.assertIs(m.af, True)
        step(const, m, "9f")  # lahf
        self.assertEqual(m.regs[const.RAX] >> 8 & 0xFF, 0x12)

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run_bt(mod, 0x10, 4)
            step(mod, m, "4839c0")  # cmp rax, rax
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je


if __name__ == "__main__":
    unittest.main()
