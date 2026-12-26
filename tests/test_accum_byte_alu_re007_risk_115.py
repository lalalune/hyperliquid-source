"""Byte accumulator ALU forms (04/0c/24/2c/34/3c) in the re007 borrow-lend
codec, re007 margin identifier and risk outcome-kind interpreters.

All three decoded the accumulator ALU forms only at operand width
(05/0d/15/1d/25/2d/35/3d, plus byte 14/1c for ADC/SBB), so the byte
forms `add/or/and/sub/xor/cmp al, imm8` were rejected as unsupported
opcodes even though the executor already handles every one of those
operations at byte width through the group-1 80 form.
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ('re007_borrow_lend_codec_115', 're007_margin_identifier_115',
         'risk_outcome_kind_codec_115')


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(mod, code, rax=0, cf=False):
    class FakeImage(mod.Image):
        def __init__(self):
            self.code, self.base, self.cache = code + b'\xc3', 0x1000, {}

        def read(self, va, n):
            off = va - self.base
            return (self.code[off:off + n] + b'\xcc' * n)[:n]

    m = mod.Machine(FakeImage(), {})
    m.regs[0] = rax
    m.cf = cf
    m.run(0x1000)
    return m


class AccumulatorByteAlu(unittest.TestCase):
    def test_add_sub_cmp_byte(self):
        for name in TOOLS:
            mod = load(name)
            # add al, 1 (04 01): al=0xff -> 0, cf=1, zf=1, upper kept
            m = run(mod, bytes.fromhex('0401'), rax=0x1234_00ff)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0x1234_0000, True, True), name)
            # sub al, 1 (2c 01): al=0 -> 0xff, cf=1, upper kept
            m = run(mod, bytes.fromhex('2c01'), rax=0x5600)
            self.assertEqual((m.regs[0], m.cf, m.zf), (0x56ff, True, False), name)
            # cmp al, 0x7f (3c 7f): al=0x80 -> unchanged, of=1, cf=0
            m = run(mod, bytes.fromhex('3c7f'), rax=0x80)
            self.assertEqual((m.regs[0], m.cf, m.of), (0x80, False, True), name)

    def test_logic_byte_clears_cf_of(self):
        for name in TOOLS:
            mod = load(name)
            # or al, 0x0f (0c 0f): al=0xf0 -> 0xff, cf/of cleared
            m = run(mod, bytes.fromhex('0c0f'), rax=0x77f0, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.of, m.zf), (0x77ff, False, False, False), name)
            # and al, 0x0f (24 0f): al=0xf3 -> 0x03, cf/of cleared
            m = run(mod, bytes.fromhex('240f'), rax=0x77f3, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.of), (0x7703, False, False), name)
            # xor al, 0xff (34 ff): al=0xff -> 0, zf=1, cf/of cleared
            m = run(mod, bytes.fromhex('34ff'), rax=0x77ff, cf=True)
            self.assertEqual((m.regs[0], m.cf, m.of, m.zf), (0x7700, False, False, True), name)

    def test_rexw_still_byte_width(self):
        for name in TOOLS:
            mod = load(name)
            # rex.w add al, 1 (48 04 01): still byte width, upper kept
            m = run(mod, bytes.fromhex('480401'), rax=0x1234_00ff)
            self.assertEqual((m.regs[0], m.cf), (0x1234_0000, True), name)


if __name__ == '__main__':
    unittest.main()
