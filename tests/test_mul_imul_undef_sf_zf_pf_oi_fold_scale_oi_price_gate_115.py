#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in oi-fold-scale / oi-price-gate (#115).

Multiply instructions occur in the named bodies of both tools
(oi_fold_scale_115 body 0x37c0fd0: 48 f7 62 50 mul qword [rdx+0x50] at
0x37c1052, 48 f7 e1 mul rcx at 0x37c116d, 48 69 c2 10 27 00 00
imul rax,rdx,0x2710 at 0x37c1174, 49 0f af c7 imul rax,r15 at
0x37c12c6; oi_price_gate_115 body 0x3d987f0: 48 f7 e2 mul rdx at
0x3d98920, 48 69 c2 10 27 00 00 imul rax,rdx,0x2710 at 0x3d98927,
body 0x447c620: 4d 0f af f5 imul r14,r13 at 0x447c663).
For MUL and every IMUL form only CF/OF are defined; SF/ZF/AF/PF are
undefined (Intel SDM). One interpreter invented SF/ZF from the
truncated IMUL product, and both left SF/ZF/PF stale after the other
forms, so a later je/js/jp/setcc/cmov/lahf silently consumed a flag
value the hardware never promised.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import oi_fold_scale_115 as fold  # noqa: E402
import oi_price_gate_115 as gate  # noqa: E402

MODULES = (fold, gate)


def run(mod, hexbytes, rax=6, rdx=7):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RDX] = rdx
    machine.sf = machine.zf = machine.pf = True  # stale, must not survive
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class MulImulUndefSfZfPf(unittest.TestCase):
    def test_mul_and_imul_forms_poison_sf_zf_pf_both(self):
        for mod in MODULES:
            # mul rdx / imul rdx / imul rax,rdx / imul rax,rdx,0x2710
            for code in ("48f7e2", "48f7ea", "480fafc2",
                         "4869c210270000"):
                m = run(mod, code)
                self.assertIsNone(m.sf, (mod.__name__, code))
                self.assertIsNone(m.zf, (mod.__name__, code))
                self.assertIsNone(m.pf, (mod.__name__, code))
            m = run(mod, "48f7e2")  # 6*7: CF/OF defined and clear
            self.assertEqual(m.regs[mod.RAX], 42, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            # overflowing imul still defines CF/OF
            m = run(mod, "480fafc2", rax=1 << 62, rdx=4)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)

    def test_condition_and_lahf_on_undefined_flags_halt_both(self):
        for mod in MODULES:
            m = run(mod, "4869c210270000")  # imul rax,rdx,0x2710
            # je/jne/jbe/ja/js/jns/jp/jnp/jl/jge/jle/jg read SF/ZF/PF
            for code in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            # jo/jno/jb/jae read only OF/CF and still work
            self.assertFalse(m.condition(0), mod.__name__)
            self.assertTrue(m.condition(1), mod.__name__)
            self.assertFalse(m.condition(2), mod.__name__)
            self.assertTrue(m.condition(3), mod.__name__)
            row = mod.decode(
                lambda va, n: bytes.fromhex("9f").ljust(16, b"\x90")[:n],
                0x1000)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                m.step(row)  # lahf

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run(mod, "48f7e2")  # mul rdx
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # cmp rax,rax
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je
            row = mod.decode(
                lambda va, n: bytes.fromhex("9f").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # lahf works again
            self.assertEqual(m.regs[mod.RAX] >> 8 & 0xFF, 0x46,
                             mod.__name__)


if __name__ == "__main__":
    unittest.main()
