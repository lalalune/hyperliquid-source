#!/usr/bin/env python3
"""F6 group-3 8-bit forms (not/neg/mul/imul/div/idiv) (#115).

Both emulators only decoded TEST r/m8, imm8 (F6 /0); the decoder refused
every other F6 form ("unsupported f6 form") even though not/neg/mul/imul/
div/idiv r/m8 are valid and carry no immediate.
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


MODULES = [load("re015_rmp_write_uint_b_115"), load("re015_signed_action_rmp_115")]
VA = 0x1000


class Image:
    def __init__(self, code):
        self._code = code

    def code(self, va, count):
        return self._code.ljust(16, b"\x90")[:count]


def run(mod, hexbytes, regs=None, mem=None):
    m = mod.Machine(Image(bytes.fromhex(hexbytes)))
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    if mem:
        m.add_region(0x2000, 0x100, mem)
    m.step(VA)
    return m


class F6Group8(unittest.TestCase):
    def test_decode_lengths(self):
        for mod in MODULES:
            # not bl is 2 bytes (no immediate); test bl, imm8 is 3
            self.assertEqual(mod.decode(bytes.fromhex("f6d3"), VA)["len"], 2)
            self.assertEqual(mod.decode(bytes.fromhex("f6c30f"), VA)["len"], 3)

    def test_not_neg(self):
        for mod in MODULES:
            m = run(mod, "f6d3", {3: 0x0F})  # not bl
            self.assertEqual(m.regs[3] & 0xFF, 0xF0)
            m = run(mod, "f6db", {3: 5})  # neg bl
            self.assertEqual(m.regs[3] & 0xFF, 0xFB)
            self.assertTrue(m.cf)
            m = run(mod, "f6db", {3: 0})  # neg bl (zero: CF clear)
            self.assertEqual(m.regs[3] & 0xFF, 0)
            self.assertFalse(m.cf)
            # not byte [rbx]
            m = run(mod, "f613", {3: 0x2000}, mem=b"\x0f")
            self.assertEqual(m.load(0x2000, 1), 0xF0)

    def test_mul_imul8(self):
        for mod in MODULES:
            # mul bl: AX = 0x10 * 0x10 = 0x100, CF/OF set, upper rax kept
            m = run(mod, "f6e3", {0: 0xAAAAAAAA00000010, 3: 0x10})
            self.assertEqual(m.regs[0], 0xAAAAAAAA00000100)
            self.assertTrue(m.cf and m.of)
            # mul bl: AX = 3 * 4 = 12, CF/OF clear
            m = run(mod, "f6e3", {0: 3, 3: 4})
            self.assertEqual(m.regs[0] & 0xFFFF, 12)
            self.assertFalse(m.cf or m.of)
            # imul bl: AX = -3 * 7 = -21, AH sign-extends AL, CF/OF clear
            m = run(mod, "f6eb", {0: 0xFD, 3: 7})
            self.assertEqual(m.regs[0] & 0xFFFF, 0xFFEB)
            self.assertFalse(m.cf or m.of)
            # imul bl: AX = 0x40 * 4 = 0x100, CF/OF set
            m = run(mod, "f6eb", {0: 0x40, 3: 4})
            self.assertEqual(m.regs[0] & 0xFFFF, 0x0100)
            self.assertTrue(m.cf and m.of)

    def test_div_idiv8(self):
        for mod in MODULES:
            # div bl: AX=100 / 7 -> AL=14, AH=2, upper rax kept
            m = run(mod, "f6f3", {0: 0xAAAAAAAA00000064, 3: 7})
            self.assertEqual(m.regs[0], 0xAAAAAAAA0000020E)
            # idiv bl: AX=-21 / 4 -> AL=-5, AH=-1 (truncation toward zero)
            m = run(mod, "f6fb", {0: 0xFFEB, 3: 4})
            self.assertEqual(m.regs[0] & 0xFFFF, 0xFFFB)
            # idiv bl: AX=100 / -7 -> AL=-14, AH=2
            m = run(mod, "f6fb", {0: 100, 3: 0xF9})
            self.assertEqual(m.regs[0] & 0xFFFF, 0x02F2)
            # divide by zero and quotient overflow fail
            with self.assertRaises(mod.ToolError):
                run(mod, "f6f3", {0: 100, 3: 0})
            with self.assertRaises(mod.ToolError):
                run(mod, "f6f3", {0: 0x1000, 3: 1})
            with self.assertRaises(mod.ToolError):
                run(mod, "f6fb", {0: 0x7FFF, 3: 1})


if __name__ == "__main__":
    unittest.main()
