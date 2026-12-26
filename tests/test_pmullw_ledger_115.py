#!/usr/bin/env python3
"""PMULLW (66 0F D5) in the ledger maps/push interpreters (#115)."""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODS = [load('ledger_maps_115'), load('ledger_push_115')]


def words(vals):
    raw = struct.pack('<8H', *[v & 0xffff for v in vals])
    return [int.from_bytes(raw[:8], 'little'),
            int.from_bytes(raw[8:], 'little')]


def run(mod, code, xmm=None, regs=None, mem=None):
    ins = mod.decode_one(bytes.fromhex(code), 0, 0x1000)
    mach = mod.Machine(None, [ins])
    for reg, val in (xmm or {}).items():
        mach.xmm[reg] = list(val)
    for reg, val in (regs or {}).items():
        mach.regs[reg] = val
    if mem:
        arena = mach.arena(0x1000, strict=False)
        for addr, val in mem.items():
            mach.store(addr, 16, val[0] | (val[1] << 64))
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = True
    mach.do_sse(ins)
    return mach


class PmullwTest(unittest.TestCase):
    def test_register_low_words_and_flags(self):
        # pmullw xmm1, xmm2: low 16 bits per lane, incl. negative
        # operands (-1 * 2 = 0xfffe, 0x4000 * 4 wraps to 0).
        for mod in MODS:
            mach = run(mod, '660fd5ca',
                       {1: words([3, -1, 0x4000, 0x1234, 0, 7, -3, 0x8000]),
                        2: words([5, 2, 4, 0x10, 9, -7, -3, 2])})
            self.assertEqual(mach.xmm[1],
                             words([15, 0xfffe, 0, 0x2340, 0, 0xffcf, 9, 0]))
            self.assertTrue(mach.cf and mach.zf and mach.sf
                            and mach.of and mach.pf)

    def test_memory_source_and_alignment(self):
        # pmullw xmm1, [rax]
        for mod in MODS:
            base = 0x7000_0000_0000
            mach = run(mod, '660fd508', {1: words([2] * 8)}, {0: base},
                       {base: words([3, 4, 5, 6, 7, 8, 9, 10])})
            self.assertEqual(mach.xmm[1],
                             words([6, 8, 10, 12, 14, 16, 18, 20]))
            with self.assertRaises(mod.Unmodelled):
                run(mod, '660fd508', {1: words([2] * 8)}, {0: base + 1},
                    {base: words([3] * 8)})

    def test_rex_extension(self):
        # pmullw xmm9, xmm10
        for mod in MODS:
            mach = run(mod, '66450fd5ca',
                       {9: words([6] * 8), 10: words([7] * 8)})
            self.assertEqual(mach.xmm[9], words([42] * 8))

    def test_prefix_forms_fail_closed(self):
        # Unprefixed MMX PMULLW and F2/F3 forms are not SSE2 PMULLW.
        for mod in MODS:
            for code in ('0fd5ca', 'f2660fd5ca', 'f3660fd5ca'):
                with self.assertRaises(mod.EvidenceError):
                    mod.decode_one(bytes.fromhex(code), 0, 0x1000)


if __name__ == '__main__':
    unittest.main()
