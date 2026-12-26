#!/usr/bin/env python3
"""CMPXCHG (0F B0/B1) in the dex-registry #115 tools.

Both emulators refused CMPXCHG at decode time ('unsupported opcode
0xfb0/0xfb1') although the surrounding two-byte forms (MOVZX, CMOVcc,
SETcc, BSWAP) execute.  CMPXCHG compares the accumulator with the
destination, setting flags as CMP accumulator, destination: on
equality the source register is stored to the destination (ZF=1),
otherwise the destination is loaded into the accumulator (ZF=0).
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000
DATA = 0x10000000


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


def run(module, code, regs=None, mem=None):
    mach = module.Machine(_Image(code + b'\xc3'), set(), {}, {}, set())
    for r, v in (regs or {}).items():
        mach.regs[r] = v
    if mem is not None:
        mach.poke(DATA, mem)
    mach.run(ENTRY)
    return mach


class CmpxchgDexRegistryTest(unittest.TestCase):
    def test_dword_mismatch_loads_accumulator(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # cmpxchg edx, ecx (0f b1 d1): dest ecx=10, src edx=7,
                # accumulator eax=5 -> mismatch, eax := 10 (upper zeroed),
                # flags as cmp eax, ecx (5-10): CF=SF=1, ZF=OF=PF=0.
                mach = run(m, bytes.fromhex('0fb1d1'),
                           regs={0: 0xDEADBEEF00000005, 1: 10, 2: 7})
                self.assertEqual(mach.regs[0], 10)
                self.assertEqual(mach.regs[1], 10)
                self.assertTrue(mach.cf)
                self.assertTrue(mach.sf)
                self.assertFalse(mach.zf)
                self.assertFalse(mach.of)
                self.assertFalse(mach.pf)

    def test_dword_equal_stores_source(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                mach = run(m, bytes.fromhex('0fb1d1'),
                           regs={0: 10, 1: 10, 2: 7})
                self.assertEqual(mach.regs[1], 7)
                self.assertEqual(mach.regs[0], 10)
                self.assertTrue(mach.zf)
                self.assertFalse(mach.cf)
                self.assertFalse(mach.sf)
                self.assertFalse(mach.of)

    def test_byte_and_word_forms_preserve_upper_bits(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # cmpxchg dl, cl (0f b0 d1): al=0x81, cl=0x80 mismatch ->
                # al := 0x80, upper accumulator bits preserved, CF=0.
                mach = run(m, bytes.fromhex('0fb0d1'),
                           regs={0: 0x1122334455667781,
                                 1: 0xAABBCCDDEEFF0080, 2: 0x7F})
                self.assertEqual(mach.regs[0], 0x1122334455667780)
                self.assertEqual(mach.regs[1], 0xAABBCCDDEEFF0080)
                self.assertFalse(mach.cf)
                self.assertFalse(mach.zf)
                # Byte equality stores the source byte only.
                mach = run(m, bytes.fromhex('0fb0d1'),
                           regs={0: 0x80, 1: 0xAABBCCDDEEFF0080, 2: 0x7F})
                self.assertEqual(mach.regs[1], 0xAABBCCDDEEFF007F)
                self.assertTrue(mach.zf)
                # 66 cmpxchg dx, cx: ax=0x7fff, cx=0x8001 mismatch ->
                # ax := 0x8001 (upper preserved); 0x7fff-0x8001 sets
                # CF=SF=OF=1, ZF=0.
                mach = run(m, bytes.fromhex('660fb1d1'),
                           regs={0: 0x1122334455667FFF,
                                 1: 0xAABBCCDDEEFF8001, 2: 7})
                self.assertEqual(mach.regs[0], 0x1122334455668001)
                self.assertTrue(mach.cf)
                self.assertTrue(mach.sf)
                self.assertTrue(mach.of)
                self.assertFalse(mach.zf)

    def test_qword_memory_and_rex_source(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # cmpxchg rdx, [rbx] (48 0f b1 13), equal: store 7.
                mach = run(m, bytes.fromhex('480fb113'),
                           regs={0: 10, 2: 7, 3: DATA},
                           mem=(10).to_bytes(8, 'little'))
                self.assertEqual(mach.peek(DATA, 8),
                                 (7).to_bytes(8, 'little'))
                self.assertTrue(mach.zf)
                # Mismatch: memory unchanged, rax := memory value.
                mach = run(m, bytes.fromhex('480fb113'),
                           regs={0: 10, 2: 7, 3: DATA},
                           mem=(11).to_bytes(8, 'little'))
                self.assertEqual(mach.peek(DATA, 8),
                                 (11).to_bytes(8, 'little'))
                self.assertEqual(mach.regs[0], 11)
                self.assertTrue(mach.cf)
                self.assertFalse(mach.zf)
                # REX.W+R cmpxchg r10, rcx (4c 0f b1 d1), equal.
                mach = run(m, bytes.fromhex('4c0fb1d1'),
                           regs={0: 10, 1: 10, 10: 7})
                self.assertEqual(mach.regs[1], 7)
                self.assertTrue(mach.zf)
                # Control: movzx eax, cx (0f b7 c1) unchanged.
                mach = run(m, bytes.fromhex('0fb7c1'), regs={1: 0x1234})
                self.assertEqual(mach.regs[0], 0x1234)


if __name__ == '__main__':
    unittest.main()
