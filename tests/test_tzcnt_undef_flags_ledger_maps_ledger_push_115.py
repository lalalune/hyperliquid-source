#!/usr/bin/env python3
"""TZCNT undefined flags in ledger-maps / ledger-push (#115).

TZCNT occurs in the pinned bodies of both tools
(ledger_maps_115 hashbrown probe 0x3ed2180: f3 0f bc d3 tzcnt edx, ebx
at 0x3ed21d5; ledger_push_115 0x3ec7a90: f3 0f bc d6 tzcnt edx, esi
at 0x3ec7b08). TZCNT defines only CF (source == 0) and ZF
(count == 0); OF, SF, AF and PF are undefined (Intel SDM). Both
interpreters set CF/ZF and left the other flags holding the previous
instruction's values (AF was not even initialised), so a later
jo/js/jp/jl/setcc/cmov silently consumed stale state as if defined.
"""
import sys
import unittest
from collections import namedtuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ledger_maps_115 as maps  # noqa: E402
import ledger_push_115 as push  # noqa: E402

MODULES = (maps, push)
UNDEF = ("of", "sf", "af", "pf")
Ins = namedtuple("Ins", "va size op ops width")


def run_seq(mod, seq, regs=None):
    insns = [Ins(0x1000 + 8 * i, 8, op, ops, width)
             for i, (op, ops, width) in enumerate(seq)]
    insns.append(Ins(0x1000 + 8 * len(seq), 8, "ret", (), 64))
    machine = mod.Machine(None, insns)
    for reg, val in (regs or {}).items():
        machine.regs[reg] = val
    for flag in UNDEF + ("cf", "zf"):
        setattr(machine, flag, True)
    machine.run(0x1000)
    return machine


def run_tzcnt(mod, value):
    # tzcnt rcx, rax (rcx=1, rax=0), as in the pinned bodies' form.
    return run_seq(mod, [("tzcnt", (("r", 1, 64), ("r", 0, 64)), 64)],
                   regs={0: value})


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
            self.assertFalse(m.cond("b"), mod.__name__)    # CF defined
            self.assertTrue(m.cond("ae"), mod.__name__)
            self.assertFalse(m.cond("e"), mod.__name__)    # ZF defined
            self.assertTrue(m.cond("ne"), mod.__name__)
            for name in ("o", "s", "p", "l", "le"):        # jo/js/jp/jl/jle
                with self.assertRaises(mod.Unmodelled,
                                       msg="%s cc=%s" % (mod.__name__, name)):
                    m.cond(name)

    def test_seto_on_undef_of_halts_both(self):
        for mod in MODULES:
            with self.assertRaises(mod.Unmodelled, msg=mod.__name__):
                run_seq(mod, [("tzcnt", (("r", 1, 64), ("r", 0, 64)), 64),
                              ("seto", (("r", 0, 8),), 8)],
                        regs={0: 0x10})

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run_seq(mod, [("tzcnt", (("r", 1, 64), ("r", 0, 64)), 64),
                              ("cmp", (("r", 0, 64), ("r", 0, 64)), 64)],
                        regs={0: 0x10})
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.cond("e"), mod.__name__)


if __name__ == "__main__":
    unittest.main()
