#!/usr/bin/env python3
"""PSUBUSW (66 0F D9) in the hash-quorum / hip3-subrecord interpreters (#115)."""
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


def words(*ws):
    out = 0
    for k, w in enumerate(ws):
        out |= (w & 0xffff) << (16 * k)
    return out


class PsubuswTest(unittest.TestCase):
    def test_register_saturating_sub_and_flags(self):
        # psubusw xmm1, xmm2: each 16-bit lane saturates at zero;
        # flags untouched.  Lane 0: 0-1 -> 0; lane 1: 5-5 -> 0;
        # lane 2: 0xffff-1 -> 0xfffe; lane 3: 0x8000-0x7fff -> 1.
        a = words(0, 5, 0xffff, 0x8000, 10, 0x1234, 1, 0xffff)
        b = words(1, 5, 1, 0x7fff, 20, 0x1235, 0, 0xffff)
        want = words(0, 0, 0xfffe, 1, 0, 0, 1, 0)
        for mod in MODS:
            mach = run(mod, '660fd9ca', {1: a, 2: b})
            self.assertEqual(mach.xmm[1], want)
            self.assertEqual(mach.xmm[2], b)
            self.assertTrue(mach.zf and mach.cf and mach.of)

    def test_memory_source_and_alignment(self):
        # psubusw xmm1, [rcx]: aligned m128 source works, a
        # misaligned one is refused like PSUBUSB.
        a = words(30, 4, 50, 6, 70, 8, 90, 10)
        b = words(10, 10, 10, 10, 10, 10, 10, 10)
        want = words(20, 0, 40, 0, 60, 0, 80, 0)
        for mod in MODS:
            mach = run(mod, '660fd909', {1: a}, {1: SCRATCH},
                       {SCRATCH: b})
            self.assertEqual(mach.xmm[1], want)
            with self.assertRaises(mod.Reject):
                run(mod, '660fd909', {1: a}, {1: SCRATCH + 8},
                    {SCRATCH: b})

    def test_rex_extended_registers(self):
        # psubusw xmm9, xmm10 (66 45 0F D9 CA): REX.R/B extend both
        # operands.
        a = words(100, 2, 100, 100, 100, 100, 100, 100)
        b = words(3, 5, 7, 11, 13, 17, 19, 23)
        want = words(97, 0, 93, 89, 87, 83, 81, 77)
        for mod in MODS:
            mach = run(mod, '66450fd9ca', {9: a, 10: b})
            self.assertEqual(mach.xmm[9], want)
            self.assertEqual(mach.xmm[10], b)

    def test_mandatory_prefix(self):
        # Bare 0F D9 is the MMX form; F2/F3 0F D9 are not PSUBUSW.
        # All stay refused.
        for mod in MODS:
            for code in ('0fd9ca', 'f20fd9ca', 'f30fd9ca'):
                with self.assertRaises(mod.Reject):
                    run(mod, code, {1: 1, 2: 2})


if __name__ == '__main__':
    unittest.main()
