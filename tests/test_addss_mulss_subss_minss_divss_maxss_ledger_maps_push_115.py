#!/usr/bin/env python3
"""ADDSS/MULSS/SUBSS/MINSS/DIVSS/MAXSS (F3 0F 58/59/5C/5D/5E/5F) in two #115 tools.

Both ledger interpreters decoded the scalar-double family (F2 0F
58/59/5C/5D/5E/5F = ADDSD/MULSD/SUBSD/MINSD/DIVSD/MAXSD) but rejected
the scalar-single F3 forms with "unlisted opcode".  Only the low 32
bits take part: the source is an xmm low dword or an m32 with no
alignment requirement, destination bits 127:32 are preserved, and
EFLAGS are untouched.
"""
import importlib.util
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
VA = 0x1000


def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


# Destination low dword 1.5f with garbage above it; source low dword
# 2.25f, also with garbage above, which must not take part.
DEST = [0xDEADBEEF00000000 | f32(1.5), 0xA5A5A5A5A5A5A5A5]
SRC = [0x1234567800000000 | f32(2.25), 0x5A5A5A5A5A5A5A5A]
EXPECTED = {
    "58": f32(3.75),        # addss: 1.5 + 2.25
    "59": f32(3.375),       # mulss: 1.5 * 2.25
    "5c": f32(-0.75),       # subss: 1.5 - 2.25
    "5d": f32(1.5),         # minss
    "5e": f32(1.5 / 2.25),  # divss
    "5f": f32(2.25),        # maxss
}


class Image:
    def in_rodata(self, va, size):
        return False

    def read(self, va, size):
        raise AssertionError("no rodata in this test")


def run(module, code, xmm=None, mem32=None, mem_off=0):
    insns = [module.decode_one(code, 0, VA),
             module.decode_one(b"\xc3", 0, VA + len(code))]
    machine = module.Machine(Image(), insns)
    for r, v in (xmm or {}).items():
        machine.xmm[r] = list(v)
    if mem32 is not None:
        arena = machine.arena(64, strict=False)
        machine.store(arena.base + mem_off, 4, mem32)
        machine.regs[0] = arena.base + mem_off
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    machine.run(VA)
    return machine


class AddssFamily(unittest.TestCase):
    def test_family_register_source(self):
        for module in MODULES:
            for opcode, low in EXPECTED.items():
                code = bytes.fromhex("f30f" + opcode + "c1")
                with self.subTest(module=module.__name__, code=code.hex()):
                    m = run(module, code, xmm={0: DEST, 1: SRC})
                    self.assertEqual(
                        m.xmm[0],
                        [0xDEADBEEF00000000 | low, 0xA5A5A5A5A5A5A5A5])
                    self.assertEqual(m.xmm[1], SRC)
                    self.assertTrue(
                        (m.cf, m.zf, m.sf, m.of, m.pf) ==
                        (True, True, True, True, True))

    def test_memory_source_and_rex(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # f3 0f 58 00 = addss (%rax), %xmm0; an m32 source
                # needs no alignment, unlike the packed forms.
                m = run(module, bytes.fromhex("f30f5800"),
                        xmm={0: DEST}, mem32=f32(2.25), mem_off=1)
                self.assertEqual(m.xmm[0][0],
                                 0xDEADBEEF00000000 | EXPECTED["58"])
                # f3 44 0f 59 c1 = mulss %xmm1, %xmm8 (REX.R dest)
                m = run(module, bytes.fromhex("f3440f59c1"),
                        xmm={8: DEST, 1: SRC})
                self.assertEqual(m.xmm[8][0],
                                 0xDEADBEEF00000000 | EXPECTED["59"])
                # f3 41 0f 5c c0 = subss %xmm8, %xmm0 (REX.B source)
                m = run(module, bytes.fromhex("f3410f5cc0"),
                        xmm={0: DEST, 8: SRC})
                self.assertEqual(m.xmm[0][0],
                                 0xDEADBEEF00000000 | EXPECTED["5c"])

    def test_div_by_zero_and_overflow(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 1.5f / 0.0f = +inf, destination upper bits kept.
                m = run(module, bytes.fromhex("f30f5ec1"),
                        xmm={0: DEST, 1: [0, 0]})
                self.assertEqual(m.xmm[0][0], 0xDEADBEEF7F800000)
                # Overflow rounds to infinity, as on hardware.
                big = [f32(3.0e38), 0]
                m = run(module, bytes.fromhex("f30f59c1"),
                        xmm={0: big, 1: [f32(2.0), 0]})
                self.assertEqual(m.xmm[0][0], 0x7F800000)

    def test_minss_maxss_nan_source_payload_preserved(self):
        # Unordered: source wins verbatim, payload/sign included.
        for module in MODULES:
            for opcode in ("5d", "5f"):
                for nan_bits in (0x7FC00001, 0xFFC00001):
                    m = run(module, bytes.fromhex("f30f" + opcode + "c1"),
                            xmm={0: [0xDEADBEEF00000000 | f32(1.0), 7],
                                 1: [nan_bits, 9]})
                    self.assertEqual(m.xmm[0],
                                     [0xDEADBEEF00000000 | nan_bits, 7])

    def test_scalar_double_sibling_unchanged(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # f2 0f 58 c1 = addsd %xmm1, %xmm0: 1.5 + 2.25 = 3.75
                dest = [struct.unpack("<Q", struct.pack("<d", 1.5))[0], 7]
                src = [struct.unpack("<Q", struct.pack("<d", 2.25))[0], 9]
                m = run(module, bytes.fromhex("f20f58c1"),
                        xmm={0: dest, 1: src})
                self.assertEqual(
                    m.xmm[0][0],
                    struct.unpack("<Q", struct.pack("<d", 3.75))[0])


if __name__ == "__main__":
    unittest.main()
