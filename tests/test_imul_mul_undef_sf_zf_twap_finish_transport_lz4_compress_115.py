#!/usr/bin/env python3
"""IMUL/MUL SF/ZF undefined in twap-finish / transport-lz4-compress (#115).

Multiply instructions occur in the named bodies of both tools
(twap_finish_115 body 0x5a17dd0: 48 f7 21 mul qword [rcx] at
0x5a17f44, 48 69 ea 10050000 imul rbp,rdx,0x510 at 0x5a17f59;
transport_lz4_compress_115 body 0x477e950: 48 f7 e2 mul rdx at
0x477e9a1, 41 69 07 b179379e imul eax,[r15],0x9e3779b1 at
0x477ea0c, and body 0x477f040: 48 0f af c1 imul rax,rcx at
0x477f109).
For MUL and every IMUL form, only CF and OF are defined (set iff the
full product does not fit the destination); SF, ZF, AF and PF are
undefined (Intel SDM). Both interpreters poisoned only PF and left
SF/ZF stale, so a later je/js/jl/setcc/cmov/pushf silently consumed
the previous instruction's flag values.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_lz4_compress_115 as lz4  # noqa: E402
import twap_finish_115 as twap  # noqa: E402

MODULES = (twap, lz4)


def run(mod, hexbytes, rax=2, rcx=3):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RCX] = rcx
    machine.regs[mod.RDX] = 5
    machine.sf = machine.zf = machine.pf = True  # stale, must not survive
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class ImulMulUndefSfZf(unittest.TestCase):
    def test_imul_mul_poison_sf_zf_pf_both(self):
        for mod in MODULES:
            # imul rax,rcx / imul rax,rcx,7 / imul rcx / mul rdx
            for code in ("480fafc1", "486bc007", "48f7e9", "48f7e2"):
                m = run(mod, code)
                self.assertIsNone(m.sf, (mod.__name__, code))
                self.assertIsNone(m.zf, (mod.__name__, code))
                self.assertIsNone(m.pf, (mod.__name__, code))
                self.assertIs(m.cf, False, (mod.__name__, code))
                self.assertIs(m.of, False, (mod.__name__, code))

    def test_condition_on_undefined_sf_zf_halts_both(self):
        for mod in MODULES:
            m = run(mod, "480fafc1")  # imul rax,rcx -> 6
            self.assertEqual(m.regs[mod.RAX], 6, mod.__name__)
            # je/jne/jbe/ja/js/jns/jp/jnp/jl/jge/jle/jg read SF/ZF/PF
            for code in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            for code in ("0f94c0", "9c"):  # sete al / pushf
                row = mod.decode(
                    lambda va, n, c=code: bytes.fromhex(c).ljust(16, b"\x90")[:n],
                    0x1000)
                with self.assertRaises(mod.Halt, msg=(mod.__name__, code)):
                    m.step(row)

    def test_defined_cf_of_and_recovery_both(self):
        for mod in MODULES:
            m = run(mod, "480fafc1", rax=1 << 62, rcx=4)  # product overflows
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.of, True, mod.__name__)
            self.assertTrue(m.condition(0), mod.__name__)   # jo
            self.assertTrue(m.condition(2), mod.__name__)   # jb
            self.assertFalse(m.condition(3), mod.__name__)  # jae
            m = run(mod, "480fafc1")  # imul rax,rcx -> 6
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)  # cmp rax,rax redefines SF/ZF/PF
            m.step(row)
            self.assertTrue(m.condition(4), mod.__name__)   # je
            self.assertFalse(m.condition(8), mod.__name__)  # js


if __name__ == "__main__":
    unittest.main()
