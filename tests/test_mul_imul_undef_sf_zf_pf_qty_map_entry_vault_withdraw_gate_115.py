#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in qty-map-entry / vault-withdraw-gate (#115).

Multiply instructions occur in the named bodies of both tools
(qty_map_entry_115 body 0x4554cb0: 48 6b cd 70 imul rcx,rbp,0x70 at
0x4554d40; vault_withdraw_gate_115 body 0x44ab4a0: 48 f7 e1 mul rcx
at 0x44ab8f6, 69 c2 00ca9a3b imul eax,edx,0x3b9aca00 at 0x44ab931,
48 f7 e9 imul rcx at 0x44ab99d).
MUL and IMUL define only CF/OF; SF/ZF/AF/PF are undefined
(Intel SDM). Both tools set CF/OF but left SF/ZF/PF stale, so a
later jcc/setcc/cmov/pushf silently consumed flag values the
hardware never promised.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import qty_map_entry_115 as qty  # noqa: E402
import vault_withdraw_gate_115 as vault  # noqa: E402

MODULES = (qty, vault)


def run(mod, hexbytes, rax=100, rcx=7):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RCX] = rcx
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    machine.cf = machine.of = machine.sf = machine.zf = machine.pf = True
    step(mod, machine, hexbytes)
    return machine


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


class MulImulUndefFlags(unittest.TestCase):
    def test_mul_poisons_sf_zf_pf_keeps_cf_of_both(self):
        for mod in MODULES:
            m = run(mod, "48f7e1")  # mul rcx: 100 * 7
            self.assertEqual(m.regs[mod.RAX], 700, mod.__name__)
            self.assertEqual(m.regs[mod.RDX], 0, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            for flag in ("sf", "zf", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_imul_poisons_sf_zf_pf_both(self):
        for mod in MODULES:
            m = run(mod, "486bc107", rcx=100)  # imul rax,rcx,7
            self.assertEqual(m.regs[mod.RAX], 700, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            for flag in ("sf", "zf", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_condition_on_undefined_flags_halts_both(self):
        for mod in MODULES:
            m = run(mod, "48f7e1")  # mul rcx
            # cc 0-3 read only OF/CF (defined); cc 4-15 read SF/ZF/PF.
            self.assertTrue(m.condition(1), mod.__name__)  # jno
            self.assertTrue(m.condition(3), mod.__name__)  # jae
            for code in range(4, 16):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
        m = run(qty, "48f7e1")
        with self.assertRaises(qty.Halt):  # pushf reads SF/ZF/PF
            step(qty, m, "9c")

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run(mod, "48f7e1")  # mul rcx
            step(mod, m, "4839c0")  # cmp rax,rax
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je


if __name__ == "__main__":
    unittest.main()
