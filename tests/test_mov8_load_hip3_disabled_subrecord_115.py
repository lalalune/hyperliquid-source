#!/usr/bin/env python3
"""MOV r8, r/m8 (8a) in hip3-disabled / hip3-subrecord (#115)."""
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


MODS = [load('hip3_disabled_state_codec_115'),
        load('hip3_subrecord_helpers_115')]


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


class Mov8LoadTest(unittest.TestCase):
    def test_reg_form_preserves_upper_and_flags(self):
        # mov al, bl (8a c3): only the low byte moves, flags untouched.
        for mod in MODS:
            mach = run(mod, '8ac3',
                       {0: 0x1122334455667788, 3: 0xAABBCCDDEEFF0011})
            self.assertEqual(mach.regs[0], 0x1122334455667711)
            self.assertEqual(mach.regs[3], 0xAABBCCDDEEFF0011)
            self.assertTrue(mach.zf)
            self.assertTrue(mach.cf)
            ins = mod.decode(FakeImage(bytes.fromhex('8ac3')), ENTRY)
            self.assertEqual((ins.op, ins.reg, ins.rm, ins.ext, ins.size,
                              ins.length),
                             ('mov', 0, ('reg', 3), 'to_reg', 1, 2))

    def test_memory_form_and_store_direction_control(self):
        # mov al, [rbx] (8a 03) loads one byte; mov [rbx], al (88 03)
        # remains the store direction.
        for mod in MODS:
            mach = run(mod, '8a03', {0: 0xFF00, 3: SCRATCH},
                       {SCRATCH: 0x1122334455667788})
            self.assertEqual(mach.regs[0], 0xFF88)
            self.assertEqual(mach.load(SCRATCH, 8), 0x1122334455667788)
            mach = run(mod, '8803', {0: 0x5A, 3: SCRATCH},
                       {SCRATCH: 0x1122334455667788})
            self.assertEqual(mach.load(SCRATCH, 8), 0x112233445566775A)

    def test_rex_and_prefixes_stay_byte_sized(self):
        for mod in MODS:
            # mov r8b, bl (44 8a c3): REX.R extends the destination.
            mach = run(mod, '448ac3', {8: 0xFF00, 3: 0x7E})
            self.assertEqual(mach.regs[8], 0xFF7E)
            # mov bpl, al (40 8a e8): any REX makes reg 5 the low byte.
            mach = run(mod, '408ae8', {0: 0x3C, 5: 0xFF00})
            self.assertEqual(mach.regs[5], 0xFF3C)
            # 66h and REX.W do not widen the byte form.
            for code in ('668ac3', '488ac3'):
                mach = run(mod, code, {0: 0x1122334455667788, 3: 0x11})
                self.assertEqual(mach.regs[0], 0x1122334455667711)

    def test_legacy_high_byte_refused_without_rex(self):
        # mov ah, al (8a e0) and mov al, ah (8a c4): without REX,
        # regs 4-7 are AH/CH/DH/BH, which this subset refuses.
        for mod in MODS:
            for code in ('8ae0', '8ac4'):
                with self.assertRaises(mod.Reject):
                    mod.decode(FakeImage(bytes.fromhex(code)), ENTRY)


if __name__ == '__main__':
    unittest.main()
