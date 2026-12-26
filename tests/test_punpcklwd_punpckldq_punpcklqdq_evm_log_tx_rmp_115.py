#!/usr/bin/env python3
"""PUNPCKLWD/PUNPCKLDQ/PUNPCKLQDQ (66 0F 61/62/6C) in node #115 evaluators.

Intel SDM: PUNPCKLWD interleaves the low four words of the
destination and source, PUNPCKLDQ the low two dwords, and
PUNPCKLQDQ the low qwords, destination lane first. Both tools
decoded the sibling PUNPCKLBW (66 0F 60) but refused 66 0f 61 ca
(punpcklwd %xmm2,%xmm1) as an unsupported opcode. The bare MMX
forms (no 66) and the F2/F3 forms stay refused, and a memory
source must be 16-byte aligned like the sibling.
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


TOOLS = (load("evm_log_opcodes_115"), load("evm_tx_rmp_structs_115"))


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


def run(mod, hexcode, xmm=None, regs=None, mem=None):
    mach = mod.Machine(FakeImage(bytes.fromhex(hexcode)))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    if mem is not None:
        at, value = mem
        mach.add_region(at & ~0xfff, 0x1000)
        mach.store(at, 16, value)
    return mach, mach.step(0x1000)


class Punpckl(unittest.TestCase):
    def test_punpcklwd(self):
        a = lanes([1, 2, 3, 4, 5, 6, 7, 8], 16)
        b = lanes([101, 102, 103, 104, 105, 106, 107, 108], 16)
        want = lanes([1, 101, 2, 102, 3, 103, 4, 104], 16)
        for mod in TOOLS:
            mach, nxt = run(mod, "660f61ca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_punpckldq(self):
        a = lanes([1, 2, 3, 4], 32)
        b = lanes([101, 102, 103, 104], 32)
        want = lanes([1, 101, 2, 102], 32)
        for mod in TOOLS:
            mach, nxt = run(mod, "660f62ca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_punpcklqdq(self):
        a = lanes([0x1122334455667788, 0x99aabbccddeeff00], 64)
        b = lanes([0x0102030405060708, 0x1112131415161718], 64)
        want = lanes([0x1122334455667788, 0x0102030405060708], 64)
        for mod in TOOLS:
            mach, nxt = run(mod, "660f6cca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_memory_source_and_alignment(self):
        a = lanes([1, 2, 3, 4], 32)
        b = lanes([101, 102, 103, 104], 32)
        want = lanes([1, 101, 2, 102], 32)
        for mod in TOOLS:
            # punpckldq (%rax),%xmm1 with rax 16-byte aligned.
            mach, nxt = run(mod, "660f6208", xmm={1: a}, regs={0: 0x2000},
                            mem=(0x2000, b))
            self.assertEqual((nxt, mach.xmm[1]), (0x1004, want))
            with self.assertRaises(mod.ToolError):
                run(mod, "660f6208", xmm={1: a}, regs={0: 0x2001},
                    mem=(0x2001, b))

    def test_extended_registers_self_and_flags(self):
        a = lanes([1, 2, 3, 4, 5, 6, 7, 8], 16)
        b = lanes([101, 102, 103, 104, 105, 106, 107, 108], 16)
        want = lanes([1, 101, 2, 102, 3, 103, 4, 104], 16)
        for mod in TOOLS:
            # REX.R: punpcklwd %xmm2,%xmm9; REX.B: punpcklwd %xmm8,%xmm2.
            mach, nxt = run(mod, "66440f61ca", xmm={9: a, 2: b})
            self.assertEqual((nxt, mach.xmm[9]), (0x1005, want))
            mach, nxt = run(mod, "66410f61d0", xmm={2: a, 8: b})
            self.assertEqual((nxt, mach.xmm[2]), (0x1005, want))
            # Self interleave duplicates each low lane.
            mach, _ = run(mod, "660f61c9", xmm={1: a})
            self.assertEqual(mach.xmm[1], lanes([1, 1, 2, 2, 3, 3, 4, 4], 16))
            # Flags are untouched.
            mach = mod.Machine(FakeImage(bytes.fromhex("660f61ca")))
            mach.xmm[1], mach.xmm[2] = a, b
            mach.zf = mach.sf = mach.cf = mach.pf = True
            mach.step(0x1000)
            self.assertEqual((mach.zf, mach.sf, mach.cf, mach.pf),
                             (True, True, True, True))

    def test_refused_forms_and_sibling(self):
        for mod in TOOLS:
            # Bare MMX forms and F2/F3 mandatory prefixes stay refused.
            for hexcode in ("0f61ca", "0f62ca", "0f6cca",
                            "f2660f61ca", "f3660f62ca", "66f20f6cca"):
                with self.assertRaises(mod.ToolError, msg=hexcode):
                    run(mod, hexcode, xmm={1: 0, 2: 0})
            # Sibling punpcklbw still interleaves the low bytes.
            a = lanes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16], 8)
            b = lanes([17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32], 8)
            mach, nxt = run(mod, "660f60ca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1]),
                             (0x1004, lanes([1, 17, 2, 18, 3, 19, 4, 20,
                                             5, 21, 6, 22, 7, 23, 8, 24], 8)))


if __name__ == "__main__":
    unittest.main()
