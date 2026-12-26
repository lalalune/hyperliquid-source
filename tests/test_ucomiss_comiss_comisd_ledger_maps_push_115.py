#!/usr/bin/env python3
"""UCOMISS/COMISS/COMISD (0F 2E, 0F 2F, 66 0F 2F) in two #115 tools.

Both ledger interpreters decoded only the 66-prefixed UCOMISD
(66 0F 2E) and rejected its siblings with "unlisted opcode": the
bare single-precision UCOMISS/COMISS and the double-precision
COMISD.  ZF/PF/CF report greater (000), equal (100), less (001)
and unordered (111); SF/OF are cleared.  The single forms read
only the low dword of each operand (m32 source, unaligned ok).
"""
import importlib.util
import math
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


def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


class Image:
    def in_rodata(self, va, size):
        return False

    def read(self, va, size):
        raise AssertionError("no rodata in this test")


def run(module, code, xmm=None, mem=None, mem_off=0):
    insns = [module.decode_one(code, 0, VA),
             module.decode_one(b"\xc3", 0, VA + len(code))]
    machine = module.Machine(Image(), insns)
    for r, v in (xmm or {}).items():
        machine.xmm[r] = list(v)
    if mem is not None:
        arena = machine.arena(64, strict=False)
        machine.store(arena.base + mem_off, len(mem),
                      int.from_bytes(mem, "little"))
        machine.regs[0] = arena.base + mem_off
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    machine.run(VA)
    return machine


def flags(m):
    return (m.zf, m.pf, m.cf, m.sf, m.of)


# (dest, src, expected ZF/PF/CF/SF/OF)
CASES = [
    (2.25, 1.5, (False, False, False, False, False)),   # greater
    (1.5, 1.5, (True, False, False, False, False)),     # equal
    (1.5, 2.25, (False, False, True, False, False)),    # less
    (math.nan, 1.5, (True, True, True, False, False)),  # unordered
    (1.5, math.nan, (True, True, True, False, False)),  # unordered
    (-0.0, 0.0, (True, False, False, False, False)),    # signed zeros equal
]


class ScalarCompare(unittest.TestCase):
    def test_single_register_source(self):
        for module in MODULES:
            for code_hex in ("0f2ec1", "0f2fc1"):  # ucomiss/comiss xmm1, xmm0
                for dest, src, want in CASES:
                    with self.subTest(module=module.__name__, code=code_hex,
                                      dest=dest, src=src):
                        # Garbage above the low dword must not take part.
                        d = [0xDEADBEEF00000000 | f32(dest), 7]
                        s = [0x1234567800000000 | f32(src), 9]
                        m = run(module, bytes.fromhex(code_hex),
                                xmm={0: d, 1: s})
                        self.assertEqual(flags(m), want)
                        self.assertEqual(m.xmm[0], d)
                        self.assertEqual(m.xmm[1], s)

    def test_double_register_source(self):
        for module in MODULES:
            for code_hex in ("660f2ec1", "660f2fc1"):  # ucomisd/comisd
                for dest, src, want in CASES:
                    with self.subTest(module=module.__name__, code=code_hex,
                                      dest=dest, src=src):
                        m = run(module, bytes.fromhex(code_hex),
                                xmm={0: [f64(dest), 7], 1: [f64(src), 9]})
                        self.assertEqual(flags(m), want)

    def test_memory_source_and_rex(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 0f 2e 00 = ucomiss (%rax), %xmm0; m32, unaligned ok.
                m = run(module, bytes.fromhex("0f2e00"),
                        xmm={0: [f32(1.5), 0]},
                        mem=struct.pack("<f", 2.25), mem_off=1)
                self.assertEqual(flags(m), CASES[2][2])
                # 66 0f 2f 00 = comisd (%rax), %xmm0; m64 source.
                m = run(module, bytes.fromhex("660f2f00"),
                        xmm={0: [f64(2.25), 0]},
                        mem=struct.pack("<d", 1.5), mem_off=1)
                self.assertEqual(flags(m), CASES[0][2])
                # 44 0f 2f c1 = comiss %xmm1, %xmm8 (REX.R dest)
                m = run(module, bytes.fromhex("440f2fc1"),
                        xmm={8: [f32(1.5), 0], 1: [f32(1.5), 0]})
                self.assertEqual(flags(m), CASES[1][2])
                # 41 0f 2e c0 = ucomiss %xmm8, %xmm0 (REX.B source)
                m = run(module, bytes.fromhex("410f2ec0"),
                        xmm={0: [f32(1.5), 0], 8: [f32(2.25), 0]})
                self.assertEqual(flags(m), CASES[2][2])

    def test_rep_prefixes_rejected(self):
        for module in MODULES:
            for code_hex in ("f20f2ec1", "f30f2ec1", "f20f2fc1", "f30f2fc1"):
                with self.subTest(module=module.__name__, code=code_hex):
                    with self.assertRaises(module.EvidenceError):
                        module.decode_one(bytes.fromhex(code_hex), 0, VA)


if __name__ == "__main__":
    unittest.main()
