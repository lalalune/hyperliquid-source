#!/usr/bin/env python3
"""PADDQ (66 0F D4) in the hash-quorum / hip3-subrecord interpreters (#115)."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRY = 0x1000
SCRATCH = 0x2000_0000
MASK = (1 << 64) - 1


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


class PaddqTest(unittest.TestCase):
    def test_register_wraparound_and_flags(self):
        # paddq xmm1, xmm2: qword lanes wrap independently, no carry
        # across the lane boundary; flags untouched.
        a = (5 << 64) | MASK
        b = ((MASK - 2) << 64) | 1
        for mod in MODS:
            mach = run(mod, '660fd4ca', {1: a, 2: b})
            self.assertEqual(mach.xmm[1], 2 << 64)
            self.assertTrue(mach.zf and mach.cf and mach.of)

    def test_memory_source_and_alignment(self):
        # paddq xmm1, [rax]
        for mod in MODS:
            mach = run(mod, '660fd408', {1: (7 << 64) | 10}, {0: SCRATCH},
                       {SCRATCH: (1 << 64) | MASK})
            self.assertEqual(mach.xmm[1], (8 << 64) | 9)
            with self.assertRaises(mod.Reject):
                run(mod, '660fd408', {1: 0},
                    {0: SCRATCH + 1}, {SCRATCH: 1})

    def test_rex_extension_and_decode_shape(self):
        # paddq xmm9, xmm10
        for mod in MODS:
            mach = run(mod, '66450fd4ca',
                       {9: (1 << 64) | 2, 10: (3 << 64) | 4})
            self.assertEqual(mach.xmm[9], (4 << 64) | 6)
            ins = mod.decode(FakeImage(bytes.fromhex('660fd4ca')), ENTRY)
            self.assertEqual((ins.op, ins.reg, ins.rm, ins.length),
                             ('paddq', 1, ('reg', 2), 4))

    def test_prefix_forms_fail_closed(self):
        # Unprefixed MMX PADDQ and F2/F3 forms are not SSE2 PADDQ.
        for mod in MODS:
            for code in ('0fd4ca', 'f2660fd4ca', 'f3660fd4ca',
                         '66f20fd4ca', '66f30fd4ca'):
                with self.assertRaises(mod.Reject):
                    run(mod, code, {1: 1, 2: 2})


if __name__ == '__main__':
    unittest.main()
