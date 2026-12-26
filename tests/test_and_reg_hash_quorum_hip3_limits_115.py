#!/usr/bin/env python3
"""AND r/m,reg (21) and AND reg,r/m (23) in hash-quorum / hip3-limits (#115)."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = 0x1000
SCRATCH = 0x2000_0000


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODS = [load('hash_quorum_state_wire_115'),
        load('hip3_limits_schema_codec_115')]


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - ENTRY:va - ENTRY + n].ljust(n, b'\x90')


def run(mod, code, regs=None, mem=None):
    mach = mod.Machine(FakeImage(bytes.fromhex(code) + b'\xc3'), {})
    for reg, val in (regs or {}).items():
        mach.regs[reg] = val
    for addr, val in (mem or {}).items():
        mach.store(addr, val, 8)
    mach.zf = mach.cf = True
    mach.run(ENTRY)
    return mach


class AndRegTest(unittest.TestCase):
    def test_and_rm_reg_64_and_flags(self):
        # and rax, rbx (48 21 d8): full-width AND, CF cleared, ZF from result.
        for mod in MODS:
            mach = run(mod, '4821d8',
                       {0: 0xFF00FF00FF00FF00, 3: 0x0FF00FF00FF00FF0})
            self.assertEqual(mach.regs[0], 0x0F000F000F000F00)
            self.assertEqual(mach.regs[3], 0x0FF00FF00FF00FF0)
            self.assertFalse(mach.zf)
            self.assertFalse(mach.cf)
            mach = run(mod, '4821d8', {0: 0xF0F0, 3: 0x0F0F})
            self.assertEqual(mach.regs[0], 0)
            self.assertTrue(mach.zf)
            self.assertFalse(mach.cf)

    def test_and_reg_rm_memory_direction(self):
        # and rbx, [rax] (48 23 18) writes the register, not memory;
        # and [rax], rbx (48 21 18) writes memory, not the register.
        for mod in MODS:
            mach = run(mod, '482318', {0: SCRATCH, 3: 0xFF0F},
                       {SCRATCH: 0x0FFF})
            self.assertEqual(mach.regs[3], 0x0F0F)
            self.assertEqual(mach.load(SCRATCH, 8), 0x0FFF)
            mach = run(mod, '482118', {0: SCRATCH, 3: 0xFF0F},
                       {SCRATCH: 0x0FFF})
            self.assertEqual(mach.regs[3], 0xFF0F)
            self.assertEqual(mach.load(SCRATCH, 8), 0x0F0F)

    def test_widths_and_rex_extension(self):
        for mod in MODS:
            # and eax, ebx (21 d8): 32-bit result zero-extends.
            mach = run(mod, '21d8',
                       {0: 0xFFFFFFFF0000FFFF, 3: 0x12345678FFFF0000})
            self.assertEqual(mach.regs[0], 0)
            self.assertTrue(mach.zf)
            # and ax, bx (66 21 d8): 16-bit result preserves upper bits.
            mach = run(mod, '6621d8',
                       {0: 0x123456789ABCFF0F, 3: 0x0FF0})
            self.assertEqual(mach.regs[0], 0x123456789ABC0F00)
            # and r8, r11 (4d 21 d8): REX.R extends reg, REX.B extends r/m.
            mach = run(mod, '4d21d8', {8: 0xFF00, 11: 0x0FF0})
            self.assertEqual(mach.regs[8], 0x0F00)
            ins = mod.decode(FakeImage(bytes.fromhex('4823c3')), ENTRY)
            self.assertEqual((ins.op, ins.reg, ins.rm, ins.ext, ins.length),
                             ('and', 0, ('reg', 3), 'to_reg', 3))


if __name__ == '__main__':
    unittest.main()
