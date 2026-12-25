#!/usr/bin/env python3
"""PADDD 66 0F FE in the dex-registry stage/sub-deployer interpreters (#115).

Neither decoder had an arm for the packed dword add, so every PADDD
raised Reject("unsupported opcode") in both tools. The fix decodes and
executes it: wrapping add per 32-bit lane (no carry between lanes), an
aligned m128 source, REX.R destination extension, flags untouched; the
MMX form without 66h and F2/F3-prefixed forms stay refused.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dex_registry_stage_writers_115 as stage  # noqa: E402
import dex_registry_sub_deployers_115 as subdep  # noqa: E402

MODULES = (stage, subdep)
SRC_AT = 0x1000_0000  # scratch, 16-byte aligned


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\xc3" + b"\x90" * 16
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


def lanes(values):
    return int.from_bytes(struct.pack("<4I", *values), "little")


def make(module, hexbytes):
    img = FakeImage(bytes.fromhex(hexbytes))
    return img, module.Machine(img, set(), {}, {}, set())


class Paddd(unittest.TestCase):
    def test_register_wrapping_lanes(self):
        dest = [0x00000000, 0xFFFFFFFF, 0x80000000, 0x0000FFFF]
        src = [0x00000001, 0x00000001, 0x80000000, 0xFFFF0001]
        want = [(a + b) & 0xFFFFFFFF for a, b in zip(dest, src)]
        for module in MODULES:
            with self.subTest(module=module.__name__):
                img, m = make(module, "660ffec1")  # paddd xmm0, xmm1
                m.xmm[0] = lanes(dest)
                m.xmm[1] = lanes(src)
                m.zf = m.cf = True
                m.run(img.base, limit=10)
                self.assertEqual(m.xmm[0], lanes(want))
                self.assertEqual(m.xmm[1], lanes(src))
                self.assertTrue(m.zf and m.cf and not m.sf and not m.pf)

    def test_memory_source_and_alignment(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                img, m = make(module, "660ffe00")  # paddd xmm0, [rax]
                m.poke(SRC_AT, lanes([0x20] * 4).to_bytes(16, "little"))
                m.regs[0] = SRC_AT
                m.xmm[0] = lanes([0x10] * 4)
                m.run(img.base, limit=10)
                self.assertEqual(m.xmm[0], lanes([0x30] * 4))
                # Legacy SSE m128 must be 16-byte aligned.
                img, m = make(module, "660ffe00")
                m.poke(SRC_AT, lanes([0x20] * 4).to_bytes(16, "little"))
                m.regs[0] = SRC_AT + 1
                m.xmm[0] = lanes([0x10] * 4)
                with self.assertRaises(module.Reject):
                    m.run(img.base, limit=10)
                self.assertEqual(m.xmm[0], lanes([0x10] * 4))

    def test_rex_r_destination(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                img, m = make(module, "66440ffec1")  # paddd xmm8, xmm1
                m.xmm[8] = lanes([5] * 4)
                m.xmm[1] = lanes([7] * 4)
                m.run(img.base, limit=10)
                self.assertEqual(m.xmm[8], lanes([12] * 4))
                self.assertEqual(m.xmm[0], 0)

    def test_mmx_and_f2_f3_forms_refused(self):
        for module in MODULES:
            for hexbytes in ("0ffec1", "f3660ffec1", "f2660ffec1"):
                with self.subTest(module=module.__name__, code=hexbytes):
                    img, m = make(module, hexbytes)
                    m.xmm[0] = lanes([5] * 4)
                    m.xmm[1] = lanes([7] * 4)
                    with self.assertRaises(module.Reject):
                        m.run(img.base, limit=10)
                    self.assertEqual(m.xmm[0], lanes([5] * 4))

    def test_decode_shape(self):
        for module in MODULES:
            img = FakeImage(bytes.fromhex("660ffec1"))
            ins = module.decode(img, img.base)
            self.assertEqual(ins.mn, "paddd")
            self.assertEqual(ins.length, 4)
            self.assertEqual(ins.a, ("x", 0))
            self.assertEqual(ins.b, ("x", 1))


if __name__ == "__main__":
    unittest.main()
