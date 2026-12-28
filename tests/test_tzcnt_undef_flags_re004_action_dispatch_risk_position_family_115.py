#!/usr/bin/env python3
"""TZCNT undefined flags in re004-action-dispatch / risk-position-family (#115).

TZCNT occurs in the pinned bodies of both tools
(re004_action_dispatch_115 CALLS 0x44e0810: f3 48 0f bc c8 tzcnt rcx, rax
at 0x44e0ae5; risk_position_family115 PROBE 0x3ee6740: f3 41 0f bc db
tzcnt ebx, r11d at 0x3ee6798, and DROP 0x46ec470 tzcnt at 0x46ec745).
TZCNT defines only CF (source == 0) and ZF (count == 0); OF, SF, AF and
PF are undefined (Intel SDM). Both interpreters set CF/ZF and left the
other flags holding the previous instruction's values (AF was not even
initialised), so a later jo/js/jp/jl/setcc/cmov silently consumed stale
state as if defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re004_action_dispatch_115 as re004  # noqa: E402
import risk_position_family115 as risk  # noqa: E402

MODULES = (re004, risk)
UNDEF = ("of", "sf", "af", "pf")


def run_tzcnt(mod, value):
    machine = mod.Machine(None)
    machine.regs[0] = value
    for flag in UNDEF + ("cf", "zf"):
        setattr(machine, flag, True)
    # tzcnt rcx, rax (rcx=1, rax=0), width 8 bytes.
    machine.step(mod.Insn(0x1000, 5, "tzcnt", ("r", 1), ("r", 0), 8))
    return machine


class TzcntUndefFlags(unittest.TestCase):
    def test_cf_zf_defined_undef_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            self.assertEqual(m.regs[1], 4, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(mod, 0)
            self.assertEqual(m.regs[1], 64, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(mod, 1)
            self.assertFalse(m.cf, mod.__name__)
            self.assertTrue(m.zf, mod.__name__)

    def test_undef_flag_conditions_halt_defined_work_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            self.assertFalse(m.condition(2), mod.__name__)   # jb, CF defined
            self.assertTrue(m.condition(3), mod.__name__)    # jae
            self.assertFalse(m.condition(4), mod.__name__)   # je, ZF defined
            self.assertTrue(m.condition(5), mod.__name__)    # jne
            for code in (0, 8, 10, 12, 14):                  # jo/js/jp/jl/jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_seto_on_undef_of_halts_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(mod.Insn(0x1005, 3, "set", ("r", 0), None, 1, cc=0))

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            m.step(mod.Insn(0x1005, 3, "cmp", ("r", 0), ("r", 0), 8))
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)


if __name__ == "__main__":
    unittest.main()
