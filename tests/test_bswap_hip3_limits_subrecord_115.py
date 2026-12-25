#!/usr/bin/env python3
"""BSWAP (0F C8+rd) in the hip3 limits/subrecord #115 emulators.

Both decoders modelled MOVZX8/SETNE but refused every BSWAP form
('unsupported opcode 0xfc8'), although BSWAP r32/r64 is a plain
register-only instruction: byte-reverse the operand, zero-extend
the 32-bit result, leave flags untouched.  The 66h r16 form has an
undefined result (Intel SDM) and must stay refused; REX.W overrides
66h to the 64-bit form.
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


def run(module, code, regs=None, zf=False, cf=False):
    machine = module.Machine(FakeImage(code + b'\xc3'), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.zf, machine.cf = zf, cf
    machine.run(ENTRY)
    return machine


class BswapTest(unittest.TestCase):
    def test_bswap_r32_zero_extends(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\x0f\xc8', {0: 0x1122334455667788})
                self.assertEqual(m.regs[0], 0x88776655)

    def test_bswap_r64_rex_w(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\x48\x0f\xc9', {1: 0x0123456789abcdef})
                self.assertEqual(m.regs[1], 0xefcdab8967452301)

    def test_bswap_rex_b_extends_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\x41\x0f\xc8', {8: 0x00000000a1b2c3d4})
                self.assertEqual(m.regs[8], 0xd4c3b2a1)
                self.assertEqual(m.regs[0], 0)

    def test_bswap_66h_with_rex_w_is_64_bit(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\x66\x48\x0f\xca', {2: 0x0102030405060708})
                self.assertEqual(m.regs[2], 0x0807060504030201)

    def test_bswap_66h_r16_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Reject):
                    run(module, b'\x66\x0f\xc8', {0: 0x1234})

    def test_bswap_preserves_flags(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\x0f\xcb', {3: 0}, zf=True, cf=True)
                self.assertEqual(m.regs[3], 0)
                self.assertTrue(m.zf)
                self.assertTrue(m.cf)

    def test_bswap_decode_length_and_reg(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                ins = module.decode(FakeImage(b'\x41\x0f\xcf'), ENTRY)
                self.assertEqual((ins.op, ins.reg, ins.size, ins.length),
                                 ('bswap', 15, 4, 3))


if __name__ == '__main__':
    unittest.main()
