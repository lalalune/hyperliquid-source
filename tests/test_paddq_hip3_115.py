#!/usr/bin/env python3
"""PADDQ (66 0F D4) in the hip3 disabled-state and limits interpreters (#115)."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODS = [load('hip3_disabled_state_codec_115'),
        load('hip3_limits_schema_codec_115')]


class Image:
    def __init__(self, code):
        self.code = code + b'\xc3' + b'\xcc' * 16
        self.cache = {}

    def read(self, va, n):
        off = va - 0x1000
        return self.code[off:off + n].ljust(n, b'\xcc')


def run(mod, code, xmm=None, regs=None, mem=None):
    mach = mod.Machine(Image(code), {})
    for reg, val in (xmm or {}).items():
        mach.xmm[reg] = val
    for reg, val in (regs or {}).items():
        mach.regs[reg] = val
    for addr, val in (mem or {}).items():
        mach.store(addr, val, 16)
    mach.zf = mach.cf = True
    if hasattr(mach, 'sf'):
        mach.sf = mach.of = True
    mach.run(0x1000)
    return mach


class PaddqTest(unittest.TestCase):
    def test_register_wraparound_and_flags(self):
        # paddq xmm1, xmm2: lanes wrap independently, no carry across
        a = (5 << 64) | MASK
        b = ((MASK - 2) << 64) | 1
        for mod in MODS:
            mach = run(mod, bytes.fromhex('660fd4ca'), {1: a, 2: b})
            self.assertEqual(mach.xmm[1], 2 << 64)
            self.assertTrue(mach.zf and mach.cf)
            if hasattr(mach, 'sf'):
                self.assertTrue(mach.sf and mach.of)

    def test_memory_source_and_alignment(self):
        # paddq xmm1, [rax]
        for mod in MODS:
            mach = run(mod, bytes.fromhex('660fd408'),
                       {1: (1 << 64) | 2}, {0: 0x1000_0000},
                       {0x1000_0000: (3 << 64) | 4})
            self.assertEqual(mach.xmm[1], (4 << 64) | 6)
            with self.assertRaises(mod.Reject):
                run(mod, bytes.fromhex('660fd408'),
                    {1: 0}, {0: 0x1000_0001}, {0x1000_0000: 1})

    def test_rex_extension(self):
        # paddq xmm9, xmm10
        for mod in MODS:
            mach = run(mod, bytes.fromhex('66450fd4ca'),
                       {9: (1 << 64) | 1, 10: (2 << 64) | 2})
            self.assertEqual(mach.xmm[9], (3 << 64) | 3)

    def test_prefix_forms_fail_closed(self):
        # Unprefixed MMX PADDQ and F2/F3 mandatory-prefix forms are
        # not the SSE2 instruction and must stay refused.
        for mod in MODS:
            for code in ('0fd4ca', 'f2660fd4ca', 'f3660fd4ca'):
                with self.assertRaises(mod.Reject):
                    run(mod, bytes.fromhex(code), {1: 0, 2: 0})


if __name__ == '__main__':
    unittest.main()
