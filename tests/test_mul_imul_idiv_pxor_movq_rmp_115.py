#!/usr/bin/env python3
"""F7 mul/imul/idiv widths, pxor m128 and movq xmm,r/m64 forms (#115).

Both emulators refused mul below 64-bit, had no one-operand imul (/5) or
idiv (/7), refused pxor with a memory operand, and refused the REX.W
movq xmm, r/m64 form of 66 0f6e.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name, attrs in (("elf_index", {"sections": lambda blob: []}),
                    ("fde_extents", {"eh_frame_records": lambda blob, secs: []})):
    stub = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(stub, key, value)
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("re015_rmp_seq_newtype_115"), load("re015_rmp_vecdeque_u64_115")]
VA = 0x1000


class Image:
    def __init__(self, code):
        self._code = code

    def code(self, va, count):
        return self._code.ljust(16, b"\x90")[:count]


def run(mod, hexbytes, regs=None, xmm=None, mem=None):
    m = mod.Machine(Image(bytes.fromhex(hexbytes)))
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    for reg, value in (xmm or {}).items():
        m.xmm[reg] = value
    if mem:
        m.add_region(0x2000, 0x100, mem)
    m.step(VA)
    return m


class MulImulIdivPxorMovq(unittest.TestCase):
    def test_mul_widths(self):
        for mod in MODULES:
            # mul ebx: edx:eax = 0x10000 * 0x10000, CF/OF set
            m = run(mod, "f7e3", {0: 0x10000, 3: 0x10000})
            self.assertEqual((m.regs[2], m.regs[0]), (1, 0))
            self.assertTrue(m.cf and m.of)
            # mul bx: dx:ax = 0x1234 * 0x10, upper halves kept, CF/OF clear
            m = run(mod, "66f7e3", {0: 0xAAAAAAAA00001234, 3: 0x10, 2: 0xBBBBBBBB00000000})
            self.assertEqual(m.regs[0], 0xAAAAAAAA00002340)
            self.assertEqual(m.regs[2], 0xBBBBBBBB00000001)
            self.assertTrue(m.cf)

    def test_imul_one_operand(self):
        for mod in MODULES:
            # imul ebx: -3 * 7 = -21, sign-extended upper half, CF/OF clear
            m = run(mod, "f7eb", {0: 0xFFFFFFFD, 3: 7})
            self.assertEqual((m.regs[2], m.regs[0]), (0xFFFFFFFF, 0xFFFFFFEB))
            self.assertFalse(m.cf or m.of)
            # imul ebx: 0x40000000 * 4 overflows 32 bits, CF/OF set
            m = run(mod, "f7eb", {0: 0x40000000, 3: 4})
            self.assertEqual((m.regs[2], m.regs[0]), (1, 0))
            self.assertTrue(m.cf and m.of)
            # imul rbx: -2 * 3 = -6 at 64-bit
            m = run(mod, "48f7eb", {0: (1 << 64) - 2, 3: 3})
            self.assertEqual((m.regs[2], m.regs[0]), ((1 << 64) - 1, (1 << 64) - 6))
            self.assertFalse(m.cf or m.of)

    def test_idiv(self):
        for mod in MODULES:
            # idiv ebx: -21 / 4 = -5 remainder -1 (truncation toward zero)
            m = run(mod, "f7fb", {0: 0xFFFFFFEB, 2: 0xFFFFFFFF, 3: 4})
            self.assertEqual((m.regs[0], m.regs[2]), (0xFFFFFFFB, 0xFFFFFFFF))
            # idiv bx: 100 / 7 = 14 remainder 2, upper halves kept
            m = run(mod, "66f7fb", {0: 0xAAAAAAAA00000064, 2: 0xBBBBBBBB00000000, 3: 7})
            self.assertEqual(m.regs[0], 0xAAAAAAAA0000000E)
            self.assertEqual(m.regs[2], 0xBBBBBBBB00000002)

    def test_pxor_memory_and_movq_xmm(self):
        for mod in MODULES:
            # pxor xmm0, [rbx]; the legacy SSE form raises #GP when unaligned
            src = bytes(range(16))
            m = run(mod, "660fef03", {3: 0x2000}, xmm={0: (1 << 128) - 1}, mem=src)
            self.assertEqual(m.xmm[0], ((1 << 128) - 1) ^ int.from_bytes(src, "little"))
            with self.assertRaises(mod.ToolError):
                run(mod, "660fef03", {3: 0x2001}, mem=b"\x00" + src)
            # movq xmm0, rbx: full 64 bits, upper half zeroed; movd control
            m = run(mod, "66480f6ec3", {3: 0x1122334455667788}, xmm={0: (1 << 128) - 1})
            self.assertEqual(m.xmm[0], 0x1122334455667788)
            m = run(mod, "660f6ec3", {3: 0x1122334455667788}, xmm={0: (1 << 128) - 1})
            self.assertEqual(m.xmm[0], 0x55667788)


if __name__ == "__main__":
    unittest.main()
