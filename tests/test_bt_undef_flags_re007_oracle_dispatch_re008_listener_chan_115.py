#!/usr/bin/env python3
"""BT undefined flags in re007-oracle-dispatch / re008-listener-chan (#115).

BT occurs in the bodies both tools model (re007-oracle-dispatch NESTED
0x4233f10: 48 0f a3 c1 bt at 0x4233f28; re008-listener-chan POP
0x2cceb30: 0f a3 d6 bt at 0x2ccec90). BT defines CF only; OF/SF/PF are
undefined (Intel SDM). Both standalone Machine evaluators left OF/SF/PF
stale after bt, so a later jo/js/jp/jle/jg silently consumed an
invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re007_oracle_dispatch_115 as oracle  # noqa: E402
import re008_listener_chan_115 as listener  # noqa: E402

MODULES = (oracle, listener)


def machine(mod, rax=3, rcx=0b1000):
    m = mod.Machine(None)
    m.regs[mod.RAX] = rax  # bit index
    m.regs[mod.RCX] = rcx  # tested value
    m.of = m.sf = m.pf = True  # stale values bt must not preserve
    return m


def bt_reg(mod):
    # Decoder name "btr" is the register form of BT (0F A3).
    return mod.Insn(0x1000, 4, "btr", ("r", mod.RCX), ("r", mod.RAX), 8)


def bt_imm(mod):
    return mod.Insn(0x1000, 5, "bt", ("r", mod.RCX), ("i", 3), 8)


class BtUndefFlags(unittest.TestCase):
    def test_bt_reg_poisons_of_sf_pf_keeps_cf(self):
        for mod in MODULES:
            m = machine(mod)
            m.step(bt_reg(mod))
            self.assertIs(m.cf, True, mod.__name__)
            for flag in ("of", "sf", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = machine(mod, rax=2)
            m.step(bt_reg(mod))
            self.assertIs(m.cf, False, mod.__name__)

    def test_bt_imm_poisons_of_sf_pf_keeps_cf(self):
        for mod in MODULES:
            m = machine(mod)
            m.step(bt_imm(mod))
            self.assertIs(m.cf, True, mod.__name__)
            for flag in ("of", "sf", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_jcc_reading_undefined_flag_halts(self):
        for mod in MODULES:
            # jo, js, jp, jl, jle, jg read OF/SF/PF.
            for cc in (0, 8, 10, 12, 14, 15):
                m = machine(mod)
                m.step(bt_reg(mod))
                jcc = mod.Insn(0x2000, 2, "jcc", cc=cc, target=0x3000)
                with self.assertRaises(mod.Halt, msg=(mod.__name__, cc)):
                    m.step(jcc)

    def test_jb_jae_je_still_use_defined_flags(self):
        for mod in MODULES:
            m = machine(mod)
            m.zf = True
            m.step(bt_reg(mod))  # cf=1, zf untouched by BT
            for cc, want in ((2, 0x3000), (4, 0x3000), (5, 0x2002)):
                jcc = mod.Insn(0x2000, 2, "jcc", cc=cc, target=0x3000)
                self.assertEqual(m.step(jcc), want, (mod.__name__, cc))

    def test_cmp_restores_flags(self):
        for mod in MODULES:
            m = machine(mod)
            m.step(bt_reg(mod))
            cmp_row = mod.Insn(0x2000, 3, "cmp", ("r", mod.RAX),
                               ("r", mod.RAX), 8)
            m.step(cmp_row)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)


if __name__ == "__main__":
    unittest.main()
