"""ADC/SBB in three #115 x86 interpreters that modelled ADD/SUB only.

re007 margin-mode, re007 margin-identifier and risk-outcome-kind each
decoded ADD/SUB register, group-1 immediate and accumulator forms but
rejected every ADC/SBB encoding (10-15/18-1d, 80/81/83 /2 and /3), so a
carry/borrow chain could not be interpreted at all.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import re007_margin_identifier_115 as margin_id  # noqa: E402
import re007_margin_mode_codec_115 as margin_mode  # noqa: E402
import risk_outcome_kind_codec_115 as outcome_kind  # noqa: E402

MODULES = (margin_mode, margin_id, outcome_kind)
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
    image = type('Stub', (StubImage, mod.Image), {})
    machine = mod.Machine(image(bytes(code) + b'\xc3'), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, value in (mem or {}).items():
        machine.store(addr, value, 8)
    machine.cf = cf
    machine.run(ENTRY)
    return machine


class AdcSbbTest(unittest.TestCase):
    def test_qword_register_both_directions(self):
        for mod in MODULES:
            for code in (b'\x48\x13\xc3', b'\x48\x11\xd8'):  # adc rax, rbx
                m = run(mod, code, {0: (1 << 64) - 1, 3: 0}, cf=True)
                self.assertEqual((m.regs[0], m.cf, m.zf, m.of), (0, True, True, False))
            for code in (b'\x48\x1b\xc3', b'\x48\x19\xd8'):  # sbb rax, rbx
                m = run(mod, code, {0: 0, 3: 0}, cf=True)
                self.assertEqual((m.regs[0], m.cf, m.sf), ((1 << 64) - 1, True, True))
            m = run(mod, b'\x48\x13\xc3', {0: 5, 3: 7}, cf=False)
            self.assertEqual((m.regs[0], m.cf), (12, False))
            m = run(mod, b'\x48\x1b\xc3', {0: 10, 3: 3}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (6, False))

    def test_byte_forms_preserve_upper_bits_and_overflow(self):
        for mod in MODULES:
            for code in (b'\x12\xc3', b'\x10\xd8'):  # adc al, bl: 0x7f+0+carry
                m = run(mod, code, {0: 0x1122334455667700 | 0x7f, 3: 0}, cf=True)
                self.assertEqual(m.regs[0], 0x1122334455667700 | 0x80)
                self.assertTrue(m.of)
                self.assertFalse(m.cf)
            m = run(mod, b'\x1a\xc3', {0: 0x80, 3: 0}, cf=True)  # sbb al, bl
            self.assertEqual((m.regs[0], m.of, m.cf), (0x7f, True, False))

    def test_group1_immediates(self):
        for mod in MODULES:
            m = run(mod, b'\x48\x83\xd0\x00', {0: (1 << 64) - 1}, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0, True, True))
            m = run(mod, b'\x48\x83\xd8\x00', {0: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf), ((1 << 64) - 1, True))
            m = run(mod, b'\x80\xd0\xff', {0: 1}, cf=True)  # adc al, 0xff
            self.assertEqual((m.regs[0], m.cf), (1, True))
            m = run(mod, b'\x80\xd8\x01', {0: 1}, cf=True)  # sbb al, 1
            self.assertEqual((m.regs[0], m.cf, m.sf), (0xff, True, True))
            m = run(mod, b'\x81\xd0\xff\xff\xff\xff', {0: (1 << 64) - 1})
            self.assertEqual((m.regs[0], m.cf), (0xfffffffe, True))
            m = run(mod, b'\x48\x81\xd8\xff\xff\xff\xff', {0: 5}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (5, True))

    def test_accumulator_immediates(self):
        for mod in MODULES:
            m = run(mod, b'\x14\xff', {0: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0, True))
            m = run(mod, b'\x1c\x01', {0: 0}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0xfe, True))
            m = run(mod, b'\x15\x01\x00\x00\x00', {0: (1 << 64) - 1})
            self.assertEqual(m.regs[0], 0)
            m = run(mod, b'\x1d\x01\x00\x00\x00', {0: 1}, cf=True)
            self.assertEqual((m.regs[0], m.cf), (0xffffffff, True))
            m = run(mod, b'\x48\x15\xff\xff\xff\xff', {0: 2})
            self.assertEqual((m.regs[0], m.cf), (1, True))

    def test_widths_rex_and_memory(self):
        for mod in MODULES:
            m = run(mod, b'\x66\x13\xc3', {0: 0x1122334455660001, 3: 2}, cf=True)
            self.assertEqual(m.regs[0], 0x1122334455660004)
            m = run(mod, b'\x13\xc3', {0: (1 << 64) - 1, 3: 0})
            self.assertEqual(m.regs[0], 0xffffffff)
            m = run(mod, b'\x4c\x13\xc3', {8: 40, 3: 1}, cf=True)
            self.assertEqual(m.regs[8], 42)
            m = run(mod, b'\x48\x13\x03', {0: 1, 3: SCRATCH}, cf=True,
                    mem={SCRATCH: 40})
            self.assertEqual(m.regs[0], 42)
            m = run(mod, b'\x48\x11\x03', {0: 1, 3: SCRATCH}, cf=True,
                    mem={SCRATCH: 40})
            self.assertEqual(m.load(SCRATCH, 8), 42)
            m = run(mod, b'\x48\x19\x03', {0: 1, 3: SCRATCH}, cf=True,
                    mem={SCRATCH: 40})
            self.assertEqual(m.load(SCRATCH, 8), 38)

    def test_legacy_high_byte_refused(self):
        for mod in MODULES:
            with self.assertRaises(mod.Reject):
                mod.decode(StubImage(b'\x12\xe0' + b'\x00' * 14), ENTRY)


if __name__ == '__main__':
    unittest.main()
