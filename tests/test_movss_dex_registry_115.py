#!/usr/bin/env python3
"""MOVSS (F3 0F 10/11) and register-form vector moves in dex #115 tools.

Both dex-registry emulators decoded the F3-prefixed 0F 10/11 forms as
128-bit MOVUPS and read/wrote the ModRM register operand of the
0F 10/11/28/29 forms as a general-purpose register.  F3 0F 10/11 is
scalar MOVSS: a register source merges only the low dword into the
destination, a memory load zeroes bits 127:32, and a store writes
only 4 bytes.  The register operand of MOVUPS/MOVAPS is an xmm
register, never the same-numbered GPR.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000
DATA = 0x10000000
A = 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
B = 0xBBBBBBBBBBBBBBBBBBBBBBBB3F800000


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('dex_registry_entry_stages_115'),
           _load('dex_registry_stage_writers_115'))


class _Image:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - ENTRY:va - ENTRY + n].ljust(n, b'\x90')


def run(module, code, xmm0=0, xmm1=0, rcx=0, mem=None):
    mach = module.Machine(_Image(code + b'\xc3'), set(), {}, {}, set())
    mach.xmm[0] = xmm0
    mach.xmm[1] = xmm1
    mach.regs[0] = DATA
    mach.regs[1] = rcx
    if mem is not None:
        mach.poke(DATA, mem)
    mach.run(ENTRY)
    return mach


class MovssDexRegistryTest(unittest.TestCase):
    def test_movss_register_merges_low_dword_only(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                mach = run(m, bytes.fromhex('f30f10c1'),
                           xmm0=A, xmm1=B, rcx=0x1234)
                self.assertEqual(mach.xmm[0], (A & ~0xFFFFFFFF) | 0x3F800000)
                self.assertEqual(mach.regs[1], 0x1234)
                mach = run(m, bytes.fromhex('f30f11c1'),
                           xmm0=B, xmm1=A, rcx=0x1234)
                self.assertEqual(mach.xmm[1], (A & ~0xFFFFFFFF) | 0x3F800000)
                self.assertEqual(mach.regs[1], 0x1234)

    def test_movss_memory_load_zeroes_upper_and_store_is_4_bytes(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                mach = run(m, bytes.fromhex('f30f1000'), xmm0=A,
                           mem=bytes.fromhex('0000803f') + b'\xee' * 12)
                self.assertEqual(mach.xmm[0], 0x3F800000)
                mach = run(m, bytes.fromhex('f30f1100'), xmm0=B,
                           mem=b'\xee' * 16)
                self.assertEqual(mach.peek(DATA, 16),
                                 bytes.fromhex('0000803f') + b'\xee' * 12)

    def test_movups_movaps_register_operand_is_xmm(self):
        for m in MODULES:
            for code in ('0f10c1', '660f10c1', '0f28c1', '660f28c1'):
                with self.subTest(m=m.__name__, code=code):
                    mach = run(m, bytes.fromhex(code),
                               xmm0=A, xmm1=B, rcx=0x1234)
                    self.assertEqual(mach.xmm[0], B)
                    self.assertEqual(mach.regs[1], 0x1234)
            for code in ('0f11c1', '0f29c1'):
                with self.subTest(m=m.__name__, code=code):
                    mach = run(m, bytes.fromhex(code),
                               xmm0=B, xmm1=A, rcx=0x1234)
                    self.assertEqual(mach.xmm[1], B)
                    self.assertEqual(mach.regs[1], 0x1234)

    def test_movups_memory_forms_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                raw = bytes(range(16))
                mach = run(m, bytes.fromhex('0f1000'), xmm0=A, mem=raw)
                self.assertEqual(mach.xmm[0], int.from_bytes(raw, 'little'))
                mach = run(m, bytes.fromhex('0f1100'), xmm0=B,
                           mem=b'\xee' * 16)
                self.assertEqual(mach.peek(DATA, 16),
                                 B.to_bytes(16, 'little'))


if __name__ == '__main__':
    unittest.main()
