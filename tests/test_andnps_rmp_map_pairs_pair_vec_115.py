#!/usr/bin/env python3
"""ANDNPS 0F 55 in the rmp map-pairs / pair-vec interpreters (#115).

Both decoders modelled the neighbouring packed-logical forms ANDPS 0F 54,
ORPS 0F 56 and XORPS 0F 57 but refused ANDNPS 0F 55, the one missing
member of that group, although the node #115 rmp-serde collect bodies
(0x222a7a0 / 0x4155980 map-as-pairs, 0x2274a90 Vec of Option<String>
pairs) mask 16-byte blocks with this form.  The 66h ANDNPD form stays
refused, matching the existing ANDPD/ORPD refusal in both tools.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import rmp_map_pairs_115 as map_pairs  # noqa: E402
import rmp_pair_vec_115 as pair_vec  # noqa: E402

MODULES = (map_pairs, pair_vec)
M128 = (1 << 128) - 1
A = 0x0f0f0f0f_33333333_55555555_aaaaaaaa
B = 0xffff0000_12345678_9abcdef0_0f0f0f0f


class FakeImage:
    def __init__(self, code):
        self._code = bytes(code)

    def code(self, va, size):
        return (self._code + b"\x90" * 16)[:size]

    def section_of(self, va):
        return None, None

    def read(self, va, size):
        return bytes(size)


def machine(mod, hexcode):
    return mod.Machine(FakeImage(bytes.fromhex(hexcode)))


class AndnpsTest(unittest.TestCase):
    def test_register_form(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod, "0f55ca")  # andnps xmm1, xmm2
                m.xmm[1], m.xmm[2] = A, B
                self.assertEqual(m.step(0x1000), 0x1003)
                self.assertEqual(m.xmm[1], (~A & B) & M128)
                self.assertEqual(m.xmm[2], B)

    def test_rex_register_form(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod, "440f55ca")  # andnps xmm9, xmm2
                m.xmm[9], m.xmm[2] = A, B
                self.assertEqual(m.step(0x1000), 0x1004)
                self.assertEqual(m.xmm[9], (~A & B) & M128)

    def test_memory_form(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod, "0f5508")  # andnps xmm1, [rax]
                m.add_region(0x20000, 0x100, B.to_bytes(16, "little"))
                m.regs[0] = 0x20000
                m.xmm[1] = A
                self.assertEqual(m.step(0x1000), 0x1003)
                self.assertEqual(m.xmm[1], (~A & B) & M128)

    def test_unaligned_memory_refused(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod, "0f5508")  # andnps xmm1, [rax]
                m.add_region(0x20000, 0x100, B.to_bytes(16, "little"))
                m.regs[0] = 0x20001
                m.xmm[1] = A
                with self.assertRaises(mod.ToolError):
                    m.step(0x1000)

    def test_andnpd_stays_refused(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod, "660f55ca")  # andnpd xmm1, xmm2
                m.xmm[1], m.xmm[2] = A, B
                with self.assertRaises(mod.ToolError):
                    m.step(0x1000)


if __name__ == "__main__":
    unittest.main()
