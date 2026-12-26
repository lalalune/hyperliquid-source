#!/usr/bin/env python3
"""ADC (add with carry) in the dex-registry #115 tools.

Both emulators decoded the ADC register/accumulator forms (10-15) but
refused to step them ('adc is not modelled'), and refused the group-1
immediate form (80/81/83 /2) at decode time, while the mirror SBB
forms executed.  ADC is ADD plus the carry-in, with CF/OF/SF/ZF/PF set
from the full sum including that carry.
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


MODULES = (_load('dex_registry_container_writers_115'),
           _load('dex_registry_sub_deployers_115'))


class _Image:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - ENTRY:va - ENTRY + n].ljust(n, b'\x90')


def run(module, code, rax=0, rcx=0, cf=False, mem=None):
    mach = module.Machine(_Image(code + b'\xc3'), set(), {}, {}, set())
    mach.regs[0] = rax
    mach.regs[1] = rcx
    mach.cf = cf
    if mem is not None:
        mach.poke(DATA, mem)
    mach.run(ENTRY)
    return mach


class AdcDexRegistryTest(unittest.TestCase):
    def test_register_form_adds_carry_in(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # adc eax, ecx with CF set: 0x7fffffff + 0 + 1 overflows.
                mach = run(m, bytes.fromhex('11c8'), rax=0x7FFFFFFF, cf=True)
                self.assertEqual(mach.regs[0], 0x80000000)
                self.assertTrue(mach.of)
                self.assertFalse(mach.cf)
                self.assertTrue(mach.sf)
                # Same operands, CF clear: plain add, no overflow.
                mach = run(m, bytes.fromhex('11c8'), rax=0x7FFFFFFF)
                self.assertEqual(mach.regs[0], 0x7FFFFFFF)
                self.assertFalse(mach.of)
                # adc ecx, eax (13 c8): destination is the reg field.
                mach = run(m, bytes.fromhex('13c8'), rax=1, rcx=0xFFFFFFFF,
                           cf=True)
                self.assertEqual(mach.regs[1], 1)
                self.assertTrue(mach.cf)
                # REX.W adc rax, rcx: -1 + 0 + carry wraps to zero.
                mach = run(m, bytes.fromhex('4811c8'),
                           rax=0xFFFFFFFFFFFFFFFF, cf=True)
                self.assertEqual(mach.regs[0], 0)
                self.assertTrue(mach.cf)
                self.assertTrue(mach.zf)
                # 66 adc ax, cx: word result, upper bits preserved.
                mach = run(m, bytes.fromhex('6611c8'),
                           rax=0x1122334455667FFF, cf=True)
                self.assertEqual(mach.regs[0], 0x1122334455668000)
                self.assertTrue(mach.of)

    def test_immediate_and_accumulator_forms(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # 83 /2 adc eax, 1 with carry-in.
                mach = run(m, bytes.fromhex('83d001'), rax=0x7FFFFFFF,
                           cf=True)
                self.assertEqual(mach.regs[0], 0x80000001)
                self.assertTrue(mach.of)
                # 81 /2 adc eax, imm32.
                mach = run(m, bytes.fromhex('81d0ffffffff'), rax=0, cf=True)
                self.assertEqual(mach.regs[0], 0)
                self.assertTrue(mach.cf)
                self.assertTrue(mach.zf)
                # 80 /2 adc al, 1: 0xff + 1 + carry = 0x101.
                mach = run(m, bytes.fromhex('80d001'), rax=0xFF, cf=True)
                self.assertEqual(mach.regs[0] & 0xFF, 1)
                self.assertTrue(mach.cf)
                self.assertFalse(mach.of)
                # 14 adc al, imm8 and 15 adc eax, imm32.
                mach = run(m, bytes.fromhex('1401'), rax=0x7F, cf=True)
                self.assertEqual(mach.regs[0] & 0xFF, 0x81)
                self.assertTrue(mach.of)
                mach = run(m, bytes.fromhex('1501000000'), rax=0xFFFFFFFE,
                           cf=True)
                self.assertEqual(mach.regs[0], 0)
                self.assertTrue(mach.cf)

    def test_memory_operands(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # adc [rax], ecx stores the carry-inclusive sum.
                mach = run(m, bytes.fromhex('1108'), rax=DATA, rcx=1,
                           cf=True, mem=(0xFFFFFFFF).to_bytes(4, 'little'))
                self.assertEqual(
                    int.from_bytes(mach.peek(DATA, 4), 'little'), 1)
                self.assertTrue(mach.cf)
                # adc eax, [rcx] (13 01) reads the source from memory.
                mach = run(m, bytes.fromhex('1301'), rax=0x7FFFFFFF,
                           rcx=DATA, cf=True,
                           mem=(0).to_bytes(4, 'little'))
                self.assertEqual(mach.regs[0], 0x80000000)
                self.assertTrue(mach.of)

    def test_add_and_sbb_controls_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # add eax, ecx ignores the carry-in.
                mach = run(m, bytes.fromhex('01c8'), rax=0x7FFFFFFF,
                           cf=True)
                self.assertEqual(mach.regs[0], 0x7FFFFFFF)
                # sbb eax, ecx still subtracts the borrow.
                mach = run(m, bytes.fromhex('19c8'), rax=0x7FFFFFFF,
                           cf=True)
                self.assertEqual(mach.regs[0], 0x7FFFFFFE)
                self.assertFalse(mach.cf)


if __name__ == '__main__':
    unittest.main()
