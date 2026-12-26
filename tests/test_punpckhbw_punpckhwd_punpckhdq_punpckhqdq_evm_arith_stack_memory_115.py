#!/usr/bin/env python3
"""PUNPCKHBW/HWD/HDQ/HQDQ (66 0F 68/69/6A/6D) in node #115 evaluators.

Intel SDM: these interleave the high lanes (bytes, words, dwords,
qword) of destination and source, destination lane first. Both tools
decoded the sibling PUNPCKLBW (66 0F 60) but refused 66 0f 68 ca
(punpckhbw %xmm2,%xmm1) as an unsupported opcode. The bare MMX forms
(no 66) and the F2/F3 forms stay refused, and a memory source must
be 16-byte aligned like the sibling.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_name)
    _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = ((load("evm_arith_opcodes_115"), "XMachine"),
         (load("evm_stack_memory_opcodes_115"), "Machine"))


class FakeImage:
    def __init__(self, code):
        self.blob = code
        self.relative = {}

    def code(self, va, n):
        return (self.blob + b"\x90" * 32)[:n]

    def read(self, va, n):
        return b"\x00" * n

    def section_of(self, va):
        return (None, None)


def lanes(values, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i) for i, v in enumerate(values))


def run(mod, cls, hexcode, xmm=None, regs=None, mem=None):
    mach = getattr(mod, cls)(FakeImage(bytes.fromhex(hexcode)))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    if mem is not None:
        at, value = mem
        mach.add_region(at & ~0xfff, 0x1000)
        mach.store(at, 16, value)
    return mach, mach.step(0x1000)


class Punpckh(unittest.TestCase):
    def test_punpckhbw(self):
        a = lanes(list(range(1, 17)), 8)
        b = lanes(list(range(101, 117)), 8)
        want = lanes([9, 109, 10, 110, 11, 111, 12, 112,
                      13, 113, 14, 114, 15, 115, 16, 116], 8)
        for mod, cls in TOOLS:
            mach, nxt = run(mod, cls, "660f68ca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_punpckhwd(self):
        a = lanes([1, 2, 3, 4, 5, 6, 7, 8], 16)
        b = lanes([101, 102, 103, 104, 105, 106, 107, 108], 16)
        want = lanes([5, 105, 6, 106, 7, 107, 8, 108], 16)
        for mod, cls in TOOLS:
            mach, nxt = run(mod, cls, "660f69ca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_punpckhdq(self):
        a = lanes([1, 2, 3, 4], 32)
        b = lanes([101, 102, 103, 104], 32)
        want = lanes([3, 103, 4, 104], 32)
        for mod, cls in TOOLS:
            mach, nxt = run(mod, cls, "660f6aca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_punpckhqdq(self):
        a = lanes([0x1122334455667788, 0x99aabbccddeeff00], 64)
        b = lanes([0x0102030405060708, 0x1112131415161718], 64)
        want = lanes([0x99aabbccddeeff00, 0x1112131415161718], 64)
        for mod, cls in TOOLS:
            mach, nxt = run(mod, cls, "660f6dca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_memory_source_and_alignment(self):
        a = lanes([1, 2, 3, 4], 32)
        b = lanes([101, 102, 103, 104], 32)
        want = lanes([3, 103, 4, 104], 32)
        for mod, cls in TOOLS:
            mach, nxt = run(mod, cls, "660f6a08", xmm={1: a}, regs={0: 0x2000},
                            mem=(0x2000, b))
            self.assertEqual((nxt, mach.xmm[1]), (0x1004, want))
            with self.assertRaises(mod.ToolError):
                run(mod, cls, "660f6a08", xmm={1: a}, regs={0: 0x2001},
                    mem=(0x2001, b))

    def test_extended_registers_self_flags_and_sibling(self):
        a = lanes([1, 2, 3, 4, 5, 6, 7, 8], 16)
        b = lanes([101, 102, 103, 104, 105, 106, 107, 108], 16)
        want = lanes([5, 105, 6, 106, 7, 107, 8, 108], 16)
        for mod, cls in TOOLS:
            mach, nxt = run(mod, cls, "66440f69ca", xmm={9: a, 2: b})
            self.assertEqual((nxt, mach.xmm[9]), (0x1005, want))
            mach, nxt = run(mod, cls, "66410f69d0", xmm={2: a, 8: b})
            self.assertEqual((nxt, mach.xmm[2]), (0x1005, want))
            mach, _ = run(mod, cls, "660f69c9", xmm={1: a})
            self.assertEqual(mach.xmm[1], lanes([5, 5, 6, 6, 7, 7, 8, 8], 16))
            mach = getattr(mod, cls)(FakeImage(bytes.fromhex("660f69ca")))
            mach.xmm[1], mach.xmm[2] = a, b
            mach.cf = mach.zf = mach.sf = mach.of = True
            mach.step(0x1000)
            self.assertTrue(mach.cf and mach.zf and mach.sf and mach.of)
            # Sibling punpcklbw still interleaves the low bytes.
            mach, _ = run(mod, cls, "660f60ca",
                          xmm={1: lanes(list(range(1, 17)), 8),
                               2: lanes(list(range(101, 117)), 8)})
            self.assertEqual(mach.xmm[1], lanes(
                [1, 101, 2, 102, 3, 103, 4, 104, 5, 105, 6, 106, 7, 107, 8, 108], 8))

    def test_bare_and_f2_f3_refused(self):
        for mod, cls in TOOLS:
            for code in ("0f68ca", "0f69ca", "0f6aca", "0f6dca",
                         "f2660f68ca", "f3660f69ca"):
                with self.assertRaises(mod.ToolError):
                    run(mod, cls, code, xmm={1: 0, 2: 0})


if __name__ == "__main__":
    unittest.main()
