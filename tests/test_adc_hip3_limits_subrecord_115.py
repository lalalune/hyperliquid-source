#!/usr/bin/env python3
"""ADC (11/13 r/m and group-1 /2) in the Hip3 limits/subrecord tools (#115).

Both tools decoded and executed the carry sibling SBB (group-1 /3)
and plain ADD, but every ADC form was refused: 48 11 c8 / 48 13 c8
raised "unsupported opcode" and 48 83 d0 01 / 80 d0 01 raised
"unsupported group-1 form" because GROUP1 had no /2 entry.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Img:
    def __init__(self, code):
        self.code = code + b'\x90' * 16
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va:va + n]


class AdcTest(unittest.TestCase):
    def run_code(self, mod, code, regs=None, cf=False, mem=None):
        m = mod.Machine(Img(bytes.fromhex(code) + b'\xc3'), {})
        for r, v in (regs or {}).items():
            m.regs[r] = v
        for addr, v in (mem or {}).items():
            m.store(addr, v, 8)
        m.cf = cf
        m.run(0)
        return m

    def both(self):
        return (load('hip3_limits_schema_codec_115'),
                load('hip3_subrecord_helpers_115'))

    def test_siblings_still_decode(self):
        for mod in self.both():
            self.assertEqual(mod.decode(Img(bytes.fromhex('4883d801')), 0).op, 'sbb')
            self.assertEqual(mod.decode(Img(bytes.fromhex('4801c8')), 0).op, 'add')

    def test_adc_reg_carry_chain(self):
        # adc rax, rcx twice: MAX + 0 + CF -> 0 (CF=ZF=1), then 0+0+1 -> 1.
        for mod in self.both():
            m = self.run_code(mod, '4811c84811c8', {0: MASK, 1: 0}, cf=True)
            self.assertEqual(m.regs[0], 1)
            self.assertFalse(m.cf)
            self.assertFalse(m.zf)

    def test_adc_to_reg_and_no_carry(self):
        # adc rcx, rax with CF set: 7 + 5 + 1 = 13, rax untouched.
        for mod in self.both():
            m = self.run_code(mod, '4813c8', {0: 5, 1: 7}, cf=True)
            self.assertEqual((m.regs[1], m.regs[0], m.cf), (13, 5, False))
            m = self.run_code(mod, '4813c8', {0: 5, 1: 7}, cf=False)
            self.assertEqual(m.regs[1], 12)

    def test_adc_immediates(self):
        for mod in self.both():
            # 83 /2 sign-extended imm8: 10 + (-1) + CF = 10.
            m = self.run_code(mod, '4883d0ff', {0: 10}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (10, True))  # unsigned sum overflows
            # 81 /2 imm32: 1 + 0x7fffffff + CF.
            m = self.run_code(mod, '4881d0ffffff7f', {0: 1}, cf=True)
            self.assertEqual(m.regs[0], 0x80000001)
            # 80 /2 byte imm: al 0xff + 1 wraps, upper bits preserved.
            m = self.run_code(mod, '80d001', {0: 0x123456789abcdef0 | 0xff})
            self.assertEqual(m.regs[0], 0x123456789abcde00)
            self.assertTrue(m.cf and m.zf)

    def test_adc_widths(self):
        for mod in self.both():
            # 66 11 c8 adc ax, cx: 0xffff + 0 + CF wraps, upper preserved.
            m = self.run_code(mod, '6611c8', {0: 0x123456789abcffff, 1: 0}, cf=True)
            self.assertEqual(m.regs[0], 0x123456789abc0000)
            self.assertTrue(m.cf and m.zf)
            # 11 c8 adc eax, ecx: 32-bit write zero-extends.
            m = self.run_code(mod, '11c8', {0: MASK, 1: 2}, cf=True)
            self.assertEqual(m.regs[0], 2)
            self.assertTrue(m.cf)
            # REX.B: 49 11 c8 adc r8, rcx.
            m = self.run_code(mod, '4911c8', {8: 40, 1: 1}, cf=True)
            self.assertEqual(m.regs[8], 42)

    def test_adc_memory(self):
        for mod in self.both():
            # 48 11 0b adc [rbx], rcx wraps to 0 with CF=1;
            # 48 83 13 01 adc [rbx], 1 then adds 1 + CF = 2.
            m = self.run_code(mod, '48110b48831301', {3: 0x10000000, 1: 5},
                              cf=True, mem={0x10000000: MASK - 5})
            self.assertEqual(m.load(0x10000000, 8), 2)
            self.assertFalse(m.cf)

    def test_adc_overflow_flag_where_modelled(self):
        # Subrecord tracks OF: 0x7fff... + 0 + CF overflows signed.
        mod = load('hip3_subrecord_helpers_115')
        m = self.run_code(mod, '4811c8', {0: (1 << 63) - 1, 1: 0}, cf=True)
        self.assertEqual(m.regs[0], 1 << 63)
        self.assertTrue(m.of)
        self.assertFalse(m.cf)

    def test_neighbours_still_refused(self):
        for mod in self.both():
            for code in ('10c8', '12c8', '1401', '1501000000'):
                with self.assertRaises(mod.Reject, msg=code):
                    mod.decode(Img(bytes.fromhex(code)), 0)


if __name__ == '__main__':
    unittest.main()
