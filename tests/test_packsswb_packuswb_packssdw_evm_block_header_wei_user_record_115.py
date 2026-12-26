#!/usr/bin/env python3
"""PACKSSWB/PACKUSWB/PACKSSDW (66 0F 63/67/6B) in node #115 evaluators.

Intel SDM: PACKSSWB saturates the eight signed words of the
destination into the low eight signed bytes of the result and the
eight signed words of the source into the high eight; PACKUSWB
clamps to unsigned bytes instead, and PACKSSDW saturates four
signed dwords per operand into signed words. Both tools decoded
the sibling PUNPCKLBW (66 0F 60) but refused 66 0f 63 ca
(packsswb %xmm2,%xmm1) as an unsupported opcode. The bare MMX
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


TOOLS = (load("evm_block_header_vec_115"), load("evm_wei_user_record_115"))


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


class Pack(unittest.TestCase):
    def test_packsswb_saturation(self):
        a = lanes([0, 127, 128, -129, -128, 32767, -32768, 42], 16)
        b = lanes([1, -1, 200, -200, 100, -100, 0, 255], 16)
        want = lanes([0, 127, 127, -128, -128, 127, -128, 42,
                      1, -1, 127, -128, 100, -100, 0, 127], 8)
        for mod in TOOLS:
            mach, nxt = run(mod, "660f63ca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_packuswb_saturation(self):
        a = lanes([0, 255, 256, -1, 32767, -32768, 128, 42], 16)
        b = lanes([1, 254, 300, -300, 17, 0, 999, -999], 16)
        want = lanes([0, 255, 255, 0, 255, 0, 128, 42,
                      1, 254, 255, 0, 17, 0, 255, 0], 8)
        for mod in TOOLS:
            mach, nxt = run(mod, "660f67ca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_packssdw_saturation(self):
        a = lanes([0, 32767, 32768, -32769], 32)
        b = lanes([2147483647, -2147483648, 12345, -12345], 32)
        want = lanes([0, 32767, 32767, -32768, 32767, -32768, 12345, -12345], 16)
        for mod in TOOLS:
            mach, nxt = run(mod, "660f6bca", xmm={1: a, 2: b})
            self.assertEqual((nxt, mach.xmm[1], mach.xmm[2]), (0x1004, want, b))

    def test_memory_source_and_alignment(self):
        a = lanes([500] * 8, 16)
        b = lanes([-500] * 8, 16)
        want = lanes([127] * 8 + [-128] * 8, 8)
        for mod in TOOLS:
            # packsswb (%rax),%xmm1 with rax 16-byte aligned.
            mach, nxt = run(mod, "660f6308", xmm={1: a}, regs={0: 0x2000},
                            mem=(0x2000, b))
            self.assertEqual((nxt, mach.xmm[1]), (0x1004, want))
            with self.assertRaises(mod.ToolError):
                run(mod, "660f6308", xmm={1: a}, regs={0: 0x2001},
                    mem=(0x2001, b))

    def test_extended_registers_self_and_flags(self):
        a = lanes([7] * 8, 16)
        b = lanes([-7] * 8, 16)
        want = lanes([7] * 8 + [-7] * 8, 8)
        for mod in TOOLS:
            # REX.R: packsswb %xmm2,%xmm9; REX.B: packsswb %xmm8,%xmm2.
            mach, nxt = run(mod, "66440f63ca", xmm={9: a, 2: b})
            self.assertEqual((nxt, mach.xmm[9]), (0x1005, want))
            mach, nxt = run(mod, "66410f63d0", xmm={2: a, 8: b})
            self.assertEqual((nxt, mach.xmm[2]), (0x1005, want))
            # Self pack reads both halves from the old destination.
            mach, _ = run(mod, "660f63c9", xmm={1: a})
            self.assertEqual(mach.xmm[1], lanes([7] * 16, 8))
            # Flags are untouched.
            mach = mod.Machine(FakeImage(bytes.fromhex("660f63ca")))
            mach.xmm[1], mach.xmm[2] = a, b
            mach.zf = mach.sf = mach.cf = mach.pf = True
            mach.step(0x1000)
            self.assertEqual((mach.zf, mach.sf, mach.cf, mach.pf),
                             (True, True, True, True))

    def test_refused_forms_and_sibling(self):
        for mod in TOOLS:
            # Bare MMX forms and F2/F3 mandatory prefixes stay refused.
            for hexcode in ("0f63ca", "0f67ca", "0f6bca",
                            "f2660f63ca", "f3660f67ca", "66f20f6bca"):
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
