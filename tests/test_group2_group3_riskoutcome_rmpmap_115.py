#!/usr/bin/env python3
"""Group-2 rotates/byte shifts and group-3 mul/imul/div/idiv (#115).

Both emulators refused ror/rcl/rcr/sal and the d0/d2 byte shift forms,
decoded f6 only as test, and refused f7 imul/idiv and non-64-bit mul.
A masked shift count of 0 also wrote the operand back, clearing the
upper half of a 32-bit register.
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


MODULES = [load("risk_outcome_set_115"), load("rmp_map_pairs_115")]
VA = 0x1000


class Image:
    def __init__(self, code):
        self._code = code

    def code(self, va, count):
        return self._code.ljust(16, b"\x90")[:count]


def run(mod, hexbytes, regs=None, cf=False):
    m = mod.Machine(Image(bytes.fromhex(hexbytes)))
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    m.cf = cf
    m.step(VA)
    return m


class Group2Group3(unittest.TestCase):
    def test_rotates_and_sal(self):
        for mod in MODULES:
            # ror eax, 1 ; rcl eax, 1 (CF in) ; rcr eax, 1 (CF in) ; sal eax, 1
            m = run(mod, "d1c8", {0: 0x00000001})
            self.assertEqual(m.regs[0], 0x80000000)
            self.assertTrue(m.cf)
            m = run(mod, "d1d0", {0: 0x80000000}, cf=True)
            self.assertEqual(m.regs[0], 0x00000001)
            self.assertTrue(m.cf)
            m = run(mod, "d1d8", {0: 0x00000001}, cf=True)
            self.assertEqual(m.regs[0], 0x80000000)
            self.assertTrue(m.cf)
            m = run(mod, "d1f0", {0: 0x40000000})
            self.assertEqual(m.regs[0], 0x80000000)
            self.assertFalse(m.cf)
            # ror eax, 9 and rol eax, 32 (masked count 0: no write at all)
            m = run(mod, "c1c809", {0: 0x00000100})
            self.assertEqual(m.regs[0], 0x80000000)
            m = run(mod, "c1c020", {0: 0xAAAAAAAA_BBBBBBBB}, cf=True)
            self.assertEqual(m.regs[0], 0xAAAAAAAA_BBBBBBBB)
            self.assertTrue(m.cf)

    def test_byte_shift_forms_and_count_zero(self):
        for mod in MODULES:
            # rol al, 1 (d0) and ror al, cl (d2): byte width, upper RAX kept
            m = run(mod, "d0c0", {0: 0x12345678_9ABCDE81})
            self.assertEqual(m.regs[0], 0x12345678_9ABCDE03)
            m = run(mod, "d2c8", {0: 0x01, 1: 1})
            self.assertEqual(m.regs[0], 0x80)
            # shl eax, 0 / shl eax, cl with cl=32: upper half survives
            m = run(mod, "c1e000", {0: 0xAAAAAAAA_BBBBBBBB})
            self.assertEqual(m.regs[0], 0xAAAAAAAA_BBBBBBBB)
            m = run(mod, "d3e0", {0: 0xAAAAAAAA_BBBBBBBB, 1: 32})
            self.assertEqual(m.regs[0], 0xAAAAAAAA_BBBBBBBB)

    def test_group3_byte(self):
        for mod in MODULES:
            # mul bl: AL=0x10 * BL=0x10 -> AX=0x0100, CF=OF=1
            m = run(mod, "f6e3", {0: 0xDEAD0010, 3: 0x10})
            self.assertEqual(m.regs[0] & 0xFFFF, 0x0100)
            self.assertTrue(m.cf and m.of)
            # imul bl: AL=-2 * BL=3 -> AX=-6, fits AL so CF=OF=0
            m = run(mod, "f6eb", {0: 0xFE, 3: 0x03})
            self.assertEqual(m.regs[0] & 0xFFFF, 0xFFFA)
            self.assertFalse(m.cf or m.of)
            # div bl: AX=100 / 7 -> AL=14, AH=2 ; idiv bl: AX=-100 / 7 -> AL=-14, AH=-2
            m = run(mod, "f6f3", {0: 100, 3: 7})
            self.assertEqual(m.regs[0] & 0xFFFF, 0x020E)
            m = run(mod, "f6fb", {0: (-100) & 0xFFFF, 3: 7})
            self.assertEqual(m.regs[0] & 0xFFFF, 0xFEF2)
            # not bl / neg bl
            m = run(mod, "f6d3", {3: 0x0F})
            self.assertEqual(m.regs[3] & 0xFF, 0xF0)
            m = run(mod, "f6db", {3: 0x01})
            self.assertEqual(m.regs[3] & 0xFF, 0xFF)
            self.assertTrue(m.cf)
            with self.assertRaises(Exception):
                run(mod, "f6f3", {0: 100, 3: 0})  # div by zero

    def test_group3_wide(self):
        for mod in MODULES:
            # mul ebx: EAX=0x10000 * EBX=0x10000 -> EDX:EAX = 1:0
            m = run(mod, "f7e3", {0: 0x10000, 3: 0x10000})
            self.assertEqual((m.regs[2], m.regs[0]), (1, 0))
            self.assertTrue(m.cf and m.of)
            # mul bx (66h): AX=0x100 * BX=0x100 -> DX:AX = 1:0, uppers kept
            m = run(mod, "66f7e3", {0: 0xAAAA00000100, 3: 0x100, 2: 0xBBBB00000000})
            self.assertEqual(m.regs[0], 0xAAAA00000000)
            self.assertEqual(m.regs[2], 0xBBBB00000001)
            # imul ebx: EAX=-2 * EBX=3 -> EDX:EAX = -6 sign-extended, CF=OF=0
            m = run(mod, "f7eb", {0: (-2) & 0xFFFFFFFF, 3: 3})
            self.assertEqual((m.regs[2], m.regs[0]), (0xFFFFFFFF, 0xFFFFFFFA))
            self.assertFalse(m.cf or m.of)
            # idiv ebx: EDX:EAX=-100 / 7 -> EAX=-14, EDX=-2
            m = run(mod, "f7fb", {0: (-100) & 0xFFFFFFFF, 2: 0xFFFFFFFF, 3: 7})
            self.assertEqual(m.regs[0], (-14) & 0xFFFFFFFF)
            self.assertEqual(m.regs[2], (-2) & 0xFFFFFFFF)
            with self.assertRaises(Exception):
                # idiv overflow: INT32_MIN / -1
                run(mod, "f7fb", {0: 0x80000000, 2: 0xFFFFFFFF, 3: 0xFFFFFFFF})


if __name__ == "__main__":
    unittest.main()
