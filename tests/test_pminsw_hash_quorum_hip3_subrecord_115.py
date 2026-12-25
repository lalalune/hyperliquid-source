#!/usr/bin/env python3
"""PMINSW (66 0F EA) in the hash-quorum / hip3-subrecord interpreters (#115)."""
import importlib.util
import struct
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
    return int.from_bytes(
        struct.pack('<8H', *[v & 0xffff for v in vals]), 'little')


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


class PminswTest(unittest.TestCase):
    def test_register_signed_min_and_flags(self):
        # pminsw xmm1, xmm2: signed minimum per word lane, incl.
        # -32768 vs 32767 and equal lanes; flags untouched.
        for mod in MODS:
            mach = run(mod, '660feaca',
                       {1: pack([5, -1, -32768, 32767, 0, -100, 7, -7]),
                        2: pack([3, -2, 32767, -32768, 0, 100, -7, 7])})
            self.assertEqual(
                mach.xmm[1],
                pack([3, -2, -32768, -32768, 0, -100, -7, -7]))
            self.assertTrue(mach.zf and mach.cf and mach.of)

    def test_memory_source_and_alignment(self):
        # pminsw xmm1, [rax]
        for mod in MODS:
            mach = run(mod, '660fea08', {1: pack([10] * 8)}, {0: SCRATCH},
                       {SCRATCH: pack([1, 20, -1, 10, 9, 11, -32768, 32767])})
            self.assertEqual(
                mach.xmm[1],
                pack([1, 10, -1, 10, 9, 10, -32768, 10]))
            with self.assertRaises(mod.Reject):
                run(mod, '660fea08', {1: pack([10] * 8)},
                    {0: SCRATCH + 1}, {SCRATCH: pack([1] * 8)})

    def test_rex_extension_and_decode_shape(self):
        # pminsw xmm9, xmm10
        for mod in MODS:
            mach = run(mod, '66450feaca',
                       {9: pack([6, -6] * 4), 10: pack([-6, 6] * 4)})
            self.assertEqual(mach.xmm[9], pack([-6] * 8))
            ins = mod.decode(FakeImage(bytes.fromhex('660feaca')), ENTRY)
            self.assertEqual((ins.op, ins.reg, ins.rm, ins.length),
                             ('pminsw', 1, ('reg', 2), 4))

    def test_prefix_forms_fail_closed(self):
        # Unprefixed MMX PMINSW and F2/F3 forms are not SSE2 PMINSW.
        for mod in MODS:
            for code in ('0feaca', 'f2660feaca', 'f3660feaca',
                         '66f20feaca', '66f30feaca'):
                with self.assertRaises(mod.Reject):
                    run(mod, code, {1: pack([1] * 8), 2: pack([2] * 8)})


if __name__ == '__main__':
    unittest.main()
