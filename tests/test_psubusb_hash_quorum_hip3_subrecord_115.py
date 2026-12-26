#!/usr/bin/env python3
"""PSUBUSB (66 0F D8) in the hash-quorum / hip3-subrecord interpreters (#115)."""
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
        load('hip3_subrecord_helpers_115')]


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - ENTRY:va - ENTRY + n].ljust(n, b'\x90')


def pack(vals):
    return int.from_bytes(bytes(vals), 'little')


def run(mod, code, xmm=None, regs=None, mem=None):
    mach = mod.Machine(FakeImage(bytes.fromhex(code) + b'\xc3'), {})
    for reg, val in (xmm or {}).items():
        mach.xmm[reg] = val
    for reg, val in (regs or {}).items():
        mach.regs[reg] = val
    for addr, val in (mem or {}).items():
        mach.store(addr, val, 16)
    mach.zf = mach.cf = True
    mach.of = True
    mach.run(ENTRY)
    return mach


class PsubusbTest(unittest.TestCase):
    def test_register_saturating_sub_and_flags(self):
        # psubusb xmm1, xmm2: unsigned saturating byte subtraction,
        # incl. 0-255 and 255-0 saturation bounds; flags untouched.
        for mod in MODS:
            mach = run(mod, '660fd8ca',
                       {1: pack([5, 0, 255, 10, 128, 1, 200, 7] * 2),
                        2: pack([3, 255, 0, 10, 129, 2, 100, 7] * 2)})
            self.assertEqual(
                mach.xmm[1],
                pack([2, 0, 255, 0, 0, 0, 100, 0] * 2))
            self.assertTrue(mach.zf and mach.cf and mach.of)

    def test_memory_source_and_alignment(self):
        # psubusb xmm1, [rax]
        for mod in MODS:
            mach = run(mod, '660fd808', {1: pack([10] * 16)}, {0: SCRATCH},
                       {SCRATCH: pack([1, 20, 10, 0] * 4)})
            self.assertEqual(mach.xmm[1], pack([9, 0, 0, 10] * 4))
            with self.assertRaises(mod.Reject):
                run(mod, '660fd808', {1: pack([10] * 16)},
                    {0: SCRATCH + 1}, {SCRATCH: pack([1] * 16)})

    def test_rex_extension_and_decode_shape(self):
        # psubusb xmm9, xmm10
        for mod in MODS:
            mach = run(mod, '66450fd8ca',
                       {9: pack([6, 4] * 8), 10: pack([4, 6] * 8)})
            self.assertEqual(mach.xmm[9], pack([2, 0] * 8))
            ins = mod.decode(FakeImage(bytes.fromhex('660fd8ca')), ENTRY)
            self.assertEqual((ins.op, ins.reg, ins.rm, ins.length),
                             ('psubusb', 1, ('reg', 2), 4))

    def test_prefix_forms_fail_closed(self):
        # Unprefixed MMX PSUBUSB and F2/F3 forms are not SSE2 PSUBUSB.
        for mod in MODS:
            for code in ('0fd8ca', 'f2660fd8ca', 'f3660fd8ca',
                         '66f20fd8ca', '66f30fd8ca'):
                with self.assertRaises(mod.Reject):
                    run(mod, code, {1: pack([1] * 16), 2: pack([2] * 16)})


if __name__ == '__main__':
    unittest.main()
