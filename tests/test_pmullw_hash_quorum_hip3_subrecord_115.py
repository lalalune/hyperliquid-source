#!/usr/bin/env python3
"""PMULLW (66 0F D5) in the hash-quorum / hip3-subrecord interpreters (#115)."""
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


class PmullwTest(unittest.TestCase):
    def test_register_multiply_low_and_flags(self):
        # pmullw xmm1, xmm2: each 16-bit lane keeps the low half of
        # the product (signed and unsigned agree there); flags
        # untouched.  Lane 0: 0xffff*0xffff -> 0x0001; lane 1:
        # 0x8000*2 -> 0; lane 2: -3*7 -> 0xffeb.
        a = words(0xffff, 0x8000, 0xfffd, 0x1234, 0, 1, 0x0100, 0x7fff)
        b = words(0xffff, 2, 7, 0x0010, 0xffff, 0xffff, 0x0100, 2)
        want = words(0x0001, 0, 0xffeb, 0x2340, 0, 0xffff, 0, 0xfffe)
        for mod in MODS:
            mach = run(mod, '660fd5ca', {1: a, 2: b})
            self.assertEqual(mach.xmm[1], want)
            self.assertEqual(mach.xmm[2], b)
            self.assertTrue(mach.zf and mach.cf and mach.of)

    def test_memory_source_and_alignment(self):
        # pmullw xmm1, [rcx]: aligned m128 source works, a
        # misaligned one is refused like PSUBUSB.
        a = words(3, 4, 5, 6, 7, 8, 9, 10)
        b = words(10, 10, 10, 10, 10, 10, 10, 10)
        want = words(30, 40, 50, 60, 70, 80, 90, 100)
        for mod in MODS:
            mach = run(mod, '660fd509', {1: a}, {1: SCRATCH},
                       {SCRATCH: b})
            self.assertEqual(mach.xmm[1], want)
            with self.assertRaises(mod.Reject):
                run(mod, '660fd509', {1: a}, {1: SCRATCH + 8},
                    {SCRATCH: b})

    def test_rex_extended_registers(self):
        # pmullw xmm9, xmm10 (66 45 0F D5 CA): REX.R/B extend both
        # operands.
        a = words(2, 2, 2, 2, 2, 2, 2, 2)
        b = words(3, 5, 7, 11, 13, 17, 19, 23)
        want = words(6, 10, 14, 22, 26, 34, 38, 46)
        for mod in MODS:
            mach = run(mod, '66450fd5ca', {9: a, 10: b})
            self.assertEqual(mach.xmm[9], want)
            self.assertEqual(mach.xmm[10], b)

    def test_mandatory_prefix(self):
        # Bare 0F D5 is the MMX form; F2/F3 0F D5 are not PMULLW.
        # All stay refused.
        for mod in MODS:
            for code in ('0fd5ca', 'f20fd5ca', 'f30fd5ca'):
                with self.assertRaises(mod.Reject):
                    run(mod, code, {1: 1, 2: 2})


if __name__ == '__main__':
    unittest.main()
