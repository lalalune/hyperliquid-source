"""ADC/SBB forms in the re006/re007 x86 interpreters (node #115).

Both decoders modelled ADD/SUB in register, group-1 immediate and
accumulator-immediate forms but rejected every ADC/SBB encoding
(10-15/18-1d, 80/81/83 /2 and /3), so a multiword add/subtract chain
could not be interpreted at all.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import re006_tif_codec_115 as re006  # noqa: E402
import re007_borrow_lend_codec_115 as re007  # noqa: E402

MODULES = (re006, re007)
ENTRY = 0x1000
SCRATCH = 0x1000_0000


class StubImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}

    def read(self, va, n):
        off = va - ENTRY
        chunk = self.code[off:off + n] if 0 <= off < len(self.code) else b''
        return chunk + b'\x00' * (n - len(chunk))


def run(mod, code, regs=None, cf=False, mem=None):
    image = type('Stub', (StubImage, mod.Image), {})  # Machine accepts only its own module's Image
    machine = mod.Machine(image(bytes(code) + b'\xc3'), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, value in (mem or {}).items():
        machine.store(addr, value, 8)
    machine.cf = cf
    machine.run(ENTRY)
    return machine


class AdcSbbTest(unittest.TestCase):
    def test_adc_qword_register_both_directions_with_carry(self):
        for mod in MODULES:
            # adc rax, rbx ; adc rax, rbx (11 /r form, same destination)
            for code in (b'\x48\x13\xc3', b'\x48\x11\xd8'):
                m = run(mod, code, {0: (1 << 64) - 1, 3: 0}, cf=True)
                self.assertEqual(m.regs[0], 0)
                self.assertTrue(m.zf)
                self.assertTrue(m.cf)
                self.assertFalse(m.of)
            m = run(mod, b'\x48\x13\xc3', {0: 5, 3: 7}, cf=False)
            self.assertEqual((m.regs[0], m.cf), (12, False))

    def test_sbb_qword_register_both_directions_with_borrow(self):
        for mod in MODULES:
            for code in (b'\x48\x1b\xc3', b'\x48\x19\xd8'):
                m = run(mod, code, {0: 0, 3: 0}, cf=True)
                self.assertEqual(m.regs[0], (1 << 64) - 1)
                self.assertTrue(m.cf)
                self.assertTrue(m.sf)
                self.assertFalse(m.zf)
            m = run(mod, b'\x48\x1b\xc3', {0: 10, 3: 3}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (6, False))

    def test_byte_forms_preserve_upper_bits_and_set_of(self):
        for mod in MODULES:
            # adc al, bl: 0x7f + 0 + carry = 0x80 (signed overflow)
            for code in (b'\x12\xc3', b'\x10\xd8'):
                m = run(mod, code, {0: 0x112233445566778f & ~0xff | 0x7f, 3: 0},
                        cf=True)
                self.assertEqual(m.regs[0] & 0xff, 0x80)
                self.assertEqual(m.regs[0] >> 8, 0x11223344556677)
                self.assertTrue(m.of)
                self.assertTrue(m.sf)
                self.assertFalse(m.cf)
            # sbb al, bl: 0x80 - 0 - borrow = 0x7f (signed overflow)
            m = run(mod, b'\x1a\xc3', {0: 0x80, 3: 0}, cf=True)
            self.assertEqual(m.regs[0], 0x7f)
            self.assertTrue(m.of)
            self.assertFalse(m.cf)

    def test_group1_immediate_forms(self):
        for mod in MODULES:
            # adc rax, 0 (83 /2) propagates an incoming carry only
            m = run(mod, b'\x48\x83\xd0\x00', {0: (1 << 64) - 1}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0, True, True))
            # sbb rax, 0 (83 /3) propagates an incoming borrow only
            m = run(mod, b'\x48\x83\xd8\x00', {0: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf), ((1 << 64) - 1, True))
            # adc al, 0xff (80 /2); sbb al, 1 (80 /3)
            m = run(mod, b'\x80\xd0\xff', {0: 1}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (1, True, False))
            m = run(mod, b'\x80\xd8\x01', {0: 1}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.sf), (0xff, True, True))
            # adc eax, imm32 (81 /2) zero-extends; sbb rax, -1 (81 /3)
            m = run(mod, b'\x81\xd0\xff\xff\xff\xff', {0: (1 << 64) - 1}, cf=False)
            self.assertEqual((m.regs[0], m.cf), (0xfffffffe, True))
            m = run(mod, b'\x48\x81\xd8\xff\xff\xff\xff', {0: 5}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (5, True))  # borrow out of 5-(-1)-1

    def test_accumulator_immediate_forms(self):
        for mod in MODULES:
            # adc al, 0xff ; sbb al, 1
            m = run(mod, b'\x14\xff', {0: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0, True))
            m = run(mod, b'\x1c\x01', {0: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0xfe, True))
            # adc eax, 1 zero-extends; sbb eax, 1 with borrow
            m = run(mod, b'\x15\x01\x00\x00\x00', {0: (1 << 64) - 1}, cf=False)
            self.assertEqual(m.regs[0], 0)
            m = run(mod, b'\x1d\x01\x00\x00\x00', {0: 1}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0xffffffff, True))
            # adc rax, imm32 sign-extends the immediate
            m = run(mod, b'\x48\x15\xff\xff\xff\xff', {0: 2}, cf=False)
            self.assertEqual((m.regs[0], m.cf), (1, True))

    def test_word_and_dword_widths_and_rex_extended(self):
        for mod in MODULES:
            # adc ax, bx keeps the upper 48 bits
            m = run(mod, b'\x66\x13\xc3', {0: 0x1122334455660001, 3: 2}, cf=True)
            self.assertEqual(m.regs[0], 0x1122334455660004)
            # adc eax, ebx zero-extends
            m = run(mod, b'\x13\xc3', {0: (1 << 64) - 1, 3: 0}, cf=False)
            self.assertEqual(m.regs[0], 0xffffffff)
            # adc r8, rbx (REX.R)
            m = run(mod, b'\x4c\x13\xc3', {8: 40, 3: 1}, cf=True)
            self.assertEqual(m.regs[8], 42)

    def test_memory_operands(self):
        for mod in MODULES:
            # adc rax, [rbx]
            m = run(mod, b'\x48\x13\x03', {0: 1, 3: SCRATCH},
                    cf=True, mem={SCRATCH: 40})
            self.assertEqual(m.regs[0], 42)
            # adc [rbx], rax writes the sum back to memory
            m = run(mod, b'\x48\x11\x03', {0: 1, 3: SCRATCH},
                    cf=True, mem={SCRATCH: 40})
            self.assertEqual(m.load(SCRATCH, 8), 42)
            # sbb rax, [rbx] ; sbb [rbx], rax
            m = run(mod, b'\x48\x1b\x03', {0: 43, 3: SCRATCH},
                    cf=True, mem={SCRATCH: 40})
            self.assertEqual(m.regs[0], 2)
            m = run(mod, b'\x48\x19\x03', {0: 1, 3: SCRATCH},
                    cf=True, mem={SCRATCH: 40})
            self.assertEqual(m.load(SCRATCH, 8), 38)

    def test_legacy_high_byte_register_refused(self):
        for mod in MODULES:
            # adc ah, al without a REX prefix stays refused, like XADD.
            with self.assertRaises(mod.Reject):
                mod.decode(StubImage(b'\x12\xe0' + b'\x00' * 14), ENTRY)


if __name__ == '__main__':
    unittest.main()
