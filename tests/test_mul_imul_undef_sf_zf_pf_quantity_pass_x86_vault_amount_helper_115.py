#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in quantity-pass-x86 / vault-amount-helper (#115).

Multiply instructions occur in the named bodies of both tools
(quantity_pass_x86_115 body 0x2c4fe30: 48 69 e9 10050000 imul rbp,rcx,0x510
at 0x2c4fe5a, 48 f7 65 50 mul qword [rbp+0x50] at 0x2c500b6, 48 f7 e2 mul rdx
at 0x2c502ad; vault_amount_helper115 body 0x44a9430: 48 f7 e1 mul rcx at
0x44a96b7, body 0x3694920: 4c 69 c6 b0000000 imul r8,rsi,0xb0 at 0x3694966,
49 f7 e2 mul r10 at 0x3694b1f, 4c 0f af ee imul r13,rsi at 0x3694b54).
MUL and IMUL define only CF/OF; SF/ZF/AF/PF are undefined
(Intel SDM). Both tools set CF/OF but left SF/ZF/PF stale, so a
later jcc/setcc/cmov silently consumed flag values the
hardware never promised.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import quantity_pass_x86_115 as qty  # noqa: E402
import vault_amount_helper115 as vault  # noqa: E402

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

    def test_imul3_poisons_sf_zf_pf_both(self):
        for mod in MODULES:
            # imul rcx, rcx, 0x510 (7 * 1296); stale sf/zf/pf=True must not survive
            m = run(mod, "4869c910050000")
            self.assertEqual(m.regs[mod.RCX], 7 * 0x510, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            for flag in ("sf", "zf", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_condition_reading_undefined_flags_halts_both(self):
        for mod in MODULES:
            m = run(mod, "48f7e1")
            for code in range(4, 16):
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.condition(code)
            # cc 0-3 read only OF/CF, which mul defines: still work
            self.assertIs(m.condition(0), False, mod.__name__)  # jo
            self.assertIs(m.condition(2), False, mod.__name__)  # jb

    def test_cmp_after_mul_restores_flags_both(self):
        for mod in MODULES:
            m = run(mod, "48f7e1")  # mul rcx -> rax=700, sf/zf/pf undefined
            step(mod, m, "4839c8")  # cmp rax, rcx (700 vs 7)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIsNotNone(m.pf, mod.__name__)
            self.assertIs(m.condition(4), False, mod.__name__)  # je not taken path ok


if __name__ == "__main__":
    unittest.main()
