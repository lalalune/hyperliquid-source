#!/usr/bin/env python3
"""TZCNT undefined flags in action-wire-nonce-admission / node-runtime-clap-arg-display (#115).

TZCNT occurs in the pinned bodies of both tools
(action_wire_nonce_admission_115 TABLE_DROP 0x3ddd030: f3 48 0f bc c8
tzcnt rax, rax at 0x3ddd081; node_runtime_clap_arg_display_115
F_FINISH_GROW 0x1660590: f3 49 0f bc d7 tzcnt edx, r15 at 0x16605ed).
TZCNT defines only CF (source == 0) and ZF (count == 0); OF, SF, AF
and PF are undefined (Intel SDM). Both interpreters set CF/ZF and
left the other flags holding the previous instruction's values, so a
later jo/js/jp/jl/setcc/cmov silently consumed stale state as if it
were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_nonce_admission_115 as book  # noqa: E402
import node_runtime_clap_arg_display_115 as fees  # noqa: E402

MODULES = (book, fees)
TZCNT_EDX_EBX = bytes.fromhex("f30fbcd3")  # pinned tzcnt bytes
UNDEF = ("of", "sf", "af", "pf")


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def run_tzcnt(mod, value):
    machine = mod.Machine(None)
    machine.regs[mod.RBX] = value
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    for flag in UNDEF + ("cf", "zf"):
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: TZCNT_EDX_EBX.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class TzcntUndefFlags(unittest.TestCase):
    def test_cf_zf_defined_undef_flags_poisoned_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            self.assertEqual(m.regs[mod.RDX] & 0xFFFFFFFF, 4, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(mod, 0)
            self.assertEqual(m.regs[mod.RDX] & 0xFFFFFFFF, 32, mod.__name__)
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
            self.assertFalse(m.condition(2), mod.__name__)  # jb: CF defined
            self.assertTrue(m.condition(3), mod.__name__)   # jae
            self.assertFalse(m.condition(4), mod.__name__)  # je: ZF defined
            self.assertTrue(m.condition(5), mod.__name__)   # jne
            for code in (0, 8, 10, 12, 14):  # jo/js/jp/jl/jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_seto_on_undef_of_halts_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "0f90c0")  # seto al reads OF

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run_tzcnt(mod, 0x10)
            step(mod, m, "4839c0")  # cmp rax, rax
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je


if __name__ == "__main__":
    unittest.main()
