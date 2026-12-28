#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in order-price-shape / quantities-price-map (#115).

Multiply instructions occur in the named bodies of both tools
(order_price_shape_115 body 0x5a21510: 48 f7 e1 mul rcx at 0x5a21583,
49 69 ee 10 05 00 00 imul rbp,r14,0x510 at 0x5a2159b,
49 69 c6 10 27 00 00 imul rax,r14,0x2710 at 0x5a21628;
quantities_price_map_115 body 0x55be0d0: 48 69 e9 10 05 00 00
imul rbp,rcx,0x510 at 0x55be0fa, 48 f7 65 50 mul qword [rbp+0x50] at
0x55be356, 48 f7 e2 mul rdx at 0x55be54d,
48 69 c2 10 27 00 00 imul rax,rdx,0x2710 at 0x55be562).
For MUL and every IMUL form only CF/OF are defined; SF/ZF/AF/PF are
undefined (Intel SDM). Both interpreters left SF/ZF/PF stale after
mul/imul, so a later je/js/jp/setcc/cmov/pushf silently consumed a
flag value the hardware never promised.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import order_price_shape_115 as shape  # noqa: E402
import quantities_price_map_115 as qmap  # noqa: E402

MODULES = (shape, qmap)


def run(mod, hexbytes, rax=6, rdx=7):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RDX] = rdx
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    machine.sf = machine.zf = machine.pf = True  # stale, must not survive
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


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

    def test_condition_and_pushf_on_undefined_flags_halt_both(self):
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
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "9c")  # pushf

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run(mod, "48f7e2")  # mul rdx
            step(mod, m, "4839c0")  # cmp rax,rax
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je
            step(mod, m, "9c")  # pushf works again
            value = m.memory.read(m.regs[mod.RSP], 8)
            self.assertEqual(value & 0xC5, 0x44, mod.__name__)


if __name__ == "__main__":
    unittest.main()
