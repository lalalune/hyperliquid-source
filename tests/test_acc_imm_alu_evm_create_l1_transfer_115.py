#!/usr/bin/env python3
"""Accumulator-immediate ALU forms in the CREATE and L1-transfer interpreters (#115).

Both decoders already took some accumulator-immediate opcodes (05/3d and
0c/1c/24/3c) but rejected 04/14/2c (add/adc/sub al, imm8) and
0d/15/1d/25/2d/35 (or/adc/sbb/and/sub/xor eAX, imm) as unsupported.
"""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CREATE = load('evm_create_opcodes_115')
L1 = load('evm_l1_transfer_json_115')
VA = 0x400000


class FakeImage:
    def __init__(self, code):
        self._code = code

    def code(self, va, n):
        chunk = self._code[va - VA:va - VA + n]
        return chunk + b'\x90' * (n - len(chunk))


def step(mod, code, rax, cf=False):
    m = mod.Machine.__new__(mod.Machine)
    m.image = FakeImage(code)
    m.override = {}
    m.cache = {}
    m.regs = [0] * 16
    m.regs[0] = rax
    m.zf = m.sf = m.pf = False
    m.cf = cf
    m.of = False
    nxt = m.step(VA)
    return m, nxt


class AccImmAluTest(unittest.TestCase):
    def check(self, mod):
        # 04 01: add al, 1 -- 0xff + 1 wraps, CF/ZF set, upper rax kept
        m, nxt = step(mod, b'\x04\x01', 0x11223344556677ff)
        self.assertEqual((m.regs[0], nxt, m.cf, m.zf), (0x1122334455667700, VA + 2, True, True))
        # 14 00 with CF in: adc al, 0 -- 0x7f + carry = 0x80, SF/OF set
        m, _ = step(mod, b'\x14\x00', 0x7f, cf=True)
        self.assertEqual((m.regs[0], m.cf, m.sf, m.of), (0x80, False, True, True))
        # 2c 01: sub al, 1 -- 0 - 1 borrows
        m, _ = step(mod, b'\x2c\x01', 0x100)
        self.assertEqual((m.regs[0], m.cf, m.sf), (0x1ff, True, True))
        # 34 ff: xor al, 0xff -- byte form, upper rax kept, CF/OF cleared
        m, nxt = step(mod, b'\x34\xff', 0x112233445566770f, cf=True)
        self.assertEqual((m.regs[0], nxt, m.cf, m.of, m.zf), (0x11223344556677f0, VA + 2, False, False, False))
        # 0d imm32: or eax, 0xf0 -- 32-bit result zero-extends
        m, nxt = step(mod, b'\x0d\xf0\x00\x00\x00', 0xffffffff0000000f)
        self.assertEqual((m.regs[0], nxt, m.cf, m.of), (0xff, VA + 5, False, False))
        # 48 15 imm32: adc rax, -1 with CF in -- sign-extended imm, carry cancels
        m, nxt = step(mod, b'\x48\x15\xff\xff\xff\xff', 5, cf=True)
        self.assertEqual((m.regs[0], nxt, m.cf), (5, VA + 6, True))
        # 1d imm32 with CF in: sbb eax, 0 -- borrow propagates
        m, _ = step(mod, b'\x1d\x00\x00\x00\x00', 0, cf=True)
        self.assertEqual((m.regs[0], m.cf), (0xffffffff, True))
        # 25 imm32: and eax, 0x0f0f -- logic form clears CF/OF
        m, _ = step(mod, b'\x25\x0f\x0f\x00\x00', 0xffff, cf=True)
        self.assertEqual((m.regs[0], m.cf, m.of), (0x0f0f, False, False))
        # 2d imm32: sub eax, 1 -- zero result
        m, _ = step(mod, b'\x2d\x01\x00\x00\x00', 1)
        self.assertEqual((m.regs[0], m.zf, m.cf), (0, True, False))
        # 35 imm32: xor eax, -1
        m, _ = step(mod, b'\x35\xff\xff\xff\xff', 0x0f0f0f0f)
        self.assertEqual(m.regs[0], 0xf0f0f0f0)
        # 66 0d imm16: or ax, 0x8000 -- imm16 only, upper rax kept, len 4
        m, nxt = step(mod, b'\x66\x0d\x00\x80', 0x1122334455660001)
        self.assertEqual((m.regs[0], nxt, m.sf), (0x1122334455668001, VA + 4, True))
        # decode lengths: byte forms 2, imm32 forms 5, REX.W form 6
        self.assertEqual(mod.decode(b'\x04\x01' + b'\x90' * 14, VA)['len'], 2)
        self.assertEqual(mod.decode(b'\x34\xff' + b'\x90' * 14, VA)['len'], 2)
        self.assertEqual(mod.decode(b'\x35\x01\x00\x00\x00' + b'\x90' * 11, VA)['len'], 5)
        self.assertEqual(mod.decode(b'\x48\x2d\x01\x00\x00\x00' + b'\x90' * 10, VA)['len'], 6)

    def test_create(self):
        self.check(CREATE)

    def test_l1_transfer(self):
        self.check(L1)


if __name__ == '__main__':
    unittest.main()
