#!/usr/bin/env python3
"""SHLD/SHRD widths, BSF/LZCNT and MOVSX forms (#115).

Both emulators refused shld/shrd below 64-bit, refused plain bsf and
lzcnt (only tzcnt/bsr decoded), and did not decode movsx r/m8|16.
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


MODULES = [load("rmp_pair_vec_115"), load("rmp_newtype_forward_115")]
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


class ShldShrdBsfLzcntMovsx(unittest.TestCase):
    def test_shld_shrd_widths(self):
        for mod in MODULES:
            # shld eax, ebx, 4 / shrd eax, ebx, 4
            m = run(mod, "0fa4d804", {0: 0x12345678, 3: 0x9ABCDEF0})
            self.assertEqual(m.regs[0], 0x23456789)
            self.assertTrue(m.cf)
            m = run(mod, "0facd804", {0: 0x12345678, 3: 0x9ABCDEF0})
            self.assertEqual(m.regs[0], 0x01234567)
            self.assertTrue(m.cf)
            # shld ax, bx, 4: 16-bit result, upper RAX kept
            m = run(mod, "660fa4d804", {0: 0xAAAAAAAA00001234, 3: 0x9ABC})
            self.assertEqual(m.regs[0], 0xAAAAAAAA00002349)
            self.assertTrue(m.cf)
            # shrd eax, ebx, cl with cl=4; 64-bit shld control
            m = run(mod, "0fadd8", {0: 0x12345678, 3: 0x9ABCDEF0, 1: 4})
            self.assertEqual(m.regs[0], 0x01234567)
            m = run(mod, "480fa4d804", {0: 0x123456789ABCDEF0, 3: 0x1111111122222222})
            self.assertEqual(m.regs[0], 0x23456789ABCDEF01)

    def test_shld_shrd_count_zero(self):
        for mod in MODULES:
            # imm8 0 and cl=32 (masked to 0 at 32-bit): no write, flags kept
            m = run(mod, "0fa4d800", {0: 0xAAAAAAAA_BBBBBBBB, 3: 1}, cf=True)
            self.assertEqual(m.regs[0], 0xAAAAAAAA_BBBBBBBB)
            self.assertTrue(m.cf)
            m = run(mod, "0fadd8", {0: 0xAAAAAAAA_BBBBBBBB, 3: 1, 1: 32}, cf=True)
            self.assertEqual(m.regs[0], 0xAAAAAAAA_BBBBBBBB)
            self.assertTrue(m.cf)

    def test_bsf_tzcnt_lzcnt_bsr(self):
        for mod in MODULES:
            # bsf eax, ebx: index of lowest set bit; zero sets ZF, dest kept
            m = run(mod, "0fbcc3", {0: 0xDEAD, 3: 0x10})
            self.assertEqual(m.regs[0], 4)
            self.assertFalse(m.zf)
            m = run(mod, "0fbcc3", {0: 0xDEAD, 3: 0})
            self.assertEqual(m.regs[0], 0xDEAD)
            self.assertTrue(m.zf)
            # tzcnt eax, ebx: zero gives the width and CF
            m = run(mod, "f30fbcc3", {3: 0})
            self.assertEqual((m.regs[0], m.cf, m.zf), (32, True, False))
            m = run(mod, "f30fbcc3", {3: 0x10})
            self.assertEqual((m.regs[0], m.cf, m.zf), (4, False, False))
            # lzcnt eax, ebx
            m = run(mod, "f30fbdc3", {3: 1})
            self.assertEqual((m.regs[0], m.cf, m.zf), (31, False, False))
            m = run(mod, "f30fbdc3", {3: 0})
            self.assertEqual((m.regs[0], m.cf, m.zf), (32, True, False))
            m = run(mod, "f30fbdc3", {3: 0x80000000})
            self.assertEqual((m.regs[0], m.cf, m.zf), (0, False, True))
            # bsr control
            m = run(mod, "0fbdc3", {0: 0xDEAD, 3: 0x10})
            self.assertEqual(m.regs[0], 4)
            m = run(mod, "0fbdc3", {0: 0xDEAD, 3: 0})
            self.assertEqual(m.regs[0], 0xDEAD)
            self.assertTrue(m.zf)

    def test_movsx(self):
        for mod in MODULES:
            # movsx eax, bl / movsx rax, bl / movsx eax, bx / movsx ax, bl
            m = run(mod, "0fbec3", {0: 0xAAAAAAAA_BBBBBBBB, 3: 0x80})
            self.assertEqual(m.regs[0], 0xFFFFFF80)
            m = run(mod, "480fbec3", {3: 0x80})
            self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFF80)
            m = run(mod, "0fbfc3", {3: 0x8000})
            self.assertEqual(m.regs[0], 0xFFFF8000)
            m = run(mod, "660fbec3", {0: 0xAAAAAAAA_BBBBBBBB, 3: 0x7F})
            self.assertEqual(m.regs[0], 0xAAAAAAAA_BBBB007F)


if __name__ == "__main__":
    unittest.main()
