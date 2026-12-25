#!/usr/bin/env python3
"""INC/DEC r/m8 (FE /0, FE /1) in the hip3 disabled/limits #115 emulators.

Both decoders modelled the FF /0 (and, in disabled, FF /1) word/dword/
qword forms but refused every FE byte form ('unsupported opcode 0xfe'),
although FE /0 and FE /1 are plain one-byte INC/DEC: the low byte wraps
modulo 256, upper register bits are preserved, ZF follows the byte
result and CF is preserved.  66h and REX.W do not widen the operand;
without REX, r/m byte regs 4-7 are AH/CH/DH/BH and stay refused, as do
the undefined FE /2-/7 encodings.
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


DISABLED = _load('hip3_disabled_state_codec_115')
LIMITS = _load('hip3_limits_schema_codec_115')
MODULES = (DISABLED, LIMITS)

ENTRY = 0x1000
SCRATCH = 0x1000_0000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + b'\xcc' * (n - len(chunk))


def run(module, code, regs=None, mem=None, zf=False, cf=False):
    machine = module.Machine(FakeImage(code + b'\xc3'), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.mem.update(mem or {})
    machine.zf, machine.cf = zf, cf
    machine.run(ENTRY)
    return machine


class IncDecByteFeTest(unittest.TestCase):
    def test_inc_al_wraps_and_preserves_upper_and_cf(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\xfe\xc0',
                        {0: 0x11223344556677ff}, cf=True)
                self.assertEqual(m.regs[0], 0x1122334455667700)
                self.assertTrue(m.zf)
                self.assertTrue(m.cf)

    def test_dec_cl_wraps_below_zero(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\xfe\xc9',
                        {1: 0x1122334455667700}, zf=True, cf=True)
                self.assertEqual(m.regs[1], 0x11223344556677ff)
                self.assertFalse(m.zf)
                self.assertTrue(m.cf)

    def test_inc_memory_byte_and_dec_memory_byte(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\xfe\x00', {0: SCRATCH},
                        mem={SCRATCH: 0x7f})
                self.assertEqual(m.mem[SCRATCH], 0x80)
                self.assertFalse(m.zf)
                m = run(module, b'\xfe\x08', {0: SCRATCH},
                        mem={SCRATCH: 0x01})
                self.assertEqual(m.mem[SCRATCH], 0x00)
                self.assertTrue(m.zf)

    def test_rex_b_inc_r8b_and_66h_rex_w_stay_byte(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\x41\xfe\xc0', {8: 0x100})
                self.assertEqual(m.regs[8], 0x101)
                self.assertEqual(m.regs[0], 0)
                m = run(module, b'\x66\xfe\xc0', {0: 0x1ff})
                self.assertEqual(m.regs[0], 0x100)
                m = run(module, b'\x48\xfe\xc0', {0: 0x1ff})
                self.assertEqual(m.regs[0], 0x100)

    def test_high_byte_and_undefined_subop_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                with self.assertRaises(module.Reject):
                    run(module, b'\xfe\xc4', {0: 0})  # INC AH
                with self.assertRaises(module.Reject):
                    run(module, b'\xfe\xd0', {0: 0})  # FE /2

    def test_decode_op_size_length(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                ins = module.decode(FakeImage(b'\xfe\xc9'), ENTRY)
                self.assertEqual((ins.op, ins.rm, ins.size, ins.length),
                                 ('dec', ('reg', 1), 1, 2))
                ins = module.decode(FakeImage(b'\x66\xfe\xc0'), ENTRY)
                self.assertEqual((ins.op, ins.size, ins.length),
                                 ('inc', 1, 3))


if __name__ == '__main__':
    unittest.main()
