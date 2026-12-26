#!/usr/bin/env python3
"""Group-1 ADC imm (/2) in the hip3 limits/subrecord #115 emulators.

Both decoders modelled every group-1 immediate form except ADC:
80/81/83 /2 raised 'unsupported group-1 form', although its mirror
SBB (/3) was already modelled.  ADC is ADD plus the incoming CF,
with CF/ZF (and OF where the model keeps it) from the full sum.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

for _name in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LIMITS = _load('hip3_limits_schema_codec_115')
SUBRECORD = _load('hip3_subrecord_helpers_115')
MODULES = (LIMITS, SUBRECORD)
ENTRY = 0x1000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + b'\xcc' * (n - len(chunk))


def run(module, code, regs=None, cf=False):
    machine = module.Machine(FakeImage(code + b'\xc3'), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.cf = cf
    machine.run(ENTRY)
    return machine


class AdcGroup1Test(unittest.TestCase):
    def test_adc_imm8_carry_in_and_out(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # adc eax, 0 with CF set: 0xffffffff + 0 + 1 wraps.
                m = run(module, b'\x83\xd0\x00', {0: 0xffffffff}, cf=True)
                self.assertEqual(m.regs[0], 0)
                self.assertTrue(m.cf)
                self.assertTrue(m.zf)
                # Same form with CF clear is a plain add.
                m = run(module, b'\x83\xd0\x00', {0: 0xffffffff}, cf=False)
                self.assertEqual(m.regs[0], 0xffffffff)
                self.assertFalse(m.cf)
                self.assertFalse(m.zf)

    def test_adc_byte_and_word_forms(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # adc al, 0xff with CF set: 0 + 0xff + 1 wraps in
                # the byte, preserving the rest of rax.
                m = run(module, b'\x80\xd0\xff',
                        {0: 0x1122334455667700}, cf=True)
                self.assertEqual(m.regs[0], 0x1122334455667700)
                self.assertTrue(m.cf)
                self.assertTrue(m.zf)
                # adc ax, 1 (66 83 d0 01) with CF set.
                m = run(module, b'\x66\x83\xd0\x01',
                        {0: 0x112233445566fffd}, cf=True)
                self.assertEqual(m.regs[0], 0x112233445566ffff)
                self.assertFalse(m.cf)

    def test_adc_imm32_rex_w_sign_extended(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # adc rax, -1 (48 81 d0 ff ff ff ff) with CF set
                # is rax + 0; with CF clear it decrements.
                m = run(module, b'\x48\x81\xd0\xff\xff\xff\xff',
                        {0: 41}, cf=True)
                self.assertEqual(m.regs[0], 41)
                self.assertTrue(m.cf)
                m = run(module, b'\x48\x81\xd0\xff\xff\xff\xff',
                        {0: 41}, cf=False)
                self.assertEqual(m.regs[0], 40)
                self.assertTrue(m.cf)  # 41 + 0xffff...ff carries out

    def test_adc_overflow_flag_subrecord(self):
        # adc al, 0 with CF set: 0x7f + 0 + 1 = 0x80 overflows.
        m = run(SUBRECORD, b'\x80\xd0\x00', {0: 0x7f}, cf=True)
        self.assertEqual(m.regs[0] & 0xff, 0x80)
        self.assertTrue(m.of)
        self.assertFalse(m.cf)


if __name__ == '__main__':
    unittest.main()
