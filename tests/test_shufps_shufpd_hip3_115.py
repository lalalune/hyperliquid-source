#!/usr/bin/env python3
"""SHUFPS (0F C6) / SHUFPD (66 0F C6) in the hip3 interpreters (#115)."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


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


# xmm1 lanes (low to high) 11111111 22222222 33333333 44444444,
# xmm2 lanes 55555555 66666666 77777777 88888888.
A = 0x44444444_33333333_22222222_11111111
B = 0x88888888_77777777_66666666_55555555


class ShufpsShufpdTest(unittest.TestCase):
    def test_shufps_register_and_flags(self):
        # shufps xmm1, xmm2, 0x1b: low dwords from xmm1 lanes
        # 3,2 and high dwords from xmm2 lanes 1,0.
        for mod in MODS:
            mach = run(mod, bytes.fromhex('0fc6ca1b'), {1: A, 2: B})
            self.assertEqual(
                mach.xmm[1], 0x55555555_66666666_33333333_44444444)
            self.assertTrue(mach.zf and mach.cf)
            if hasattr(mach, 'sf'):
                self.assertTrue(mach.sf and mach.of)

    def test_shufpd_register(self):
        # shufpd xmm1, xmm2, 1: low qword is xmm1's high qword,
        # high qword is xmm2's low qword; imm 2 swaps the picks.
        for mod in MODS:
            mach = run(mod, bytes.fromhex('660fc6ca01'), {1: A, 2: B})
            self.assertEqual(
                mach.xmm[1], 0x66666666_55555555_44444444_33333333)
            mach = run(mod, bytes.fromhex('660fc6ca02'), {1: A, 2: B})
            self.assertEqual(
                mach.xmm[1], 0x88888888_77777777_22222222_11111111)

    def test_memory_source_and_alignment(self):
        # shufpd xmm1, [rax], 3 and shufps xmm1, [rax], 0xe4
        # (in-order selectors) from an aligned m128 source; an
        # unaligned legacy-SSE m128 source faults #GP.
        for mod in MODS:
            mach = run(mod, bytes.fromhex('660fc60803'),
                       {1: A}, {0: 0x1000_0000}, {0x1000_0000: B})
            self.assertEqual(
                mach.xmm[1], 0x88888888_77777777_44444444_33333333)
            mach = run(mod, bytes.fromhex('0fc608e4'),
                       {1: A}, {0: 0x1000_0000}, {0x1000_0000: B})
            self.assertEqual(
                mach.xmm[1], 0x88888888_77777777_22222222_11111111)
            for code in ('660fc60803', '0fc608e4'):
                with self.assertRaises(mod.Reject):
                    run(mod, bytes.fromhex(code),
                        {1: A}, {0: 0x1000_0001}, {0x1000_0000: B})

    def test_rex_extension_and_prefix_forms_fail_closed(self):
        # shufpd xmm9, xmm10, 1; F2/F3 mandatory-prefix forms
        # are #UD and must stay refused.
        for mod in MODS:
            mach = run(mod, bytes.fromhex('66450fc6ca01'),
                       {9: A, 10: B})
            self.assertEqual(
                mach.xmm[9], 0x66666666_55555555_44444444_33333333)
            for code in ('f20fc6ca1b', 'f30fc6ca1b',
                         'f2660fc6ca01', 'f3660fc6ca01'):
                with self.assertRaises(mod.Reject):
                    run(mod, bytes.fromhex(code), {1: A, 2: B})


if __name__ == '__main__':
    unittest.main()
