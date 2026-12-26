#!/usr/bin/env python3
"""CMOVcc r32 in the consensus-block-batch and consensus-signer-front
x86 interpreters (node #115): a false condition must leave the whole
64-bit destination register untouched (no zero-extension of the upper
half); a true condition writes the 32-bit source zero-extended."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import consensus_block_batch_115 as block_batch  # noqa: E402
import consensus_signer_front_115 as signer_front  # noqa: E402

CODE = 0x100000
MODULES = (block_batch, signer_front)
DEST = 0x1122334455667788
SRC = 0x99AABBCCDDEEFF00


class Image:
    def __init__(self, code):
        self.blob = code + b'\xc3' + bytes(64)

    def offset(self, va):
        return va - CODE


def run(mod, code, zf):
    row = mod.decode(lambda v, n: (code + b'\x90' * 16)[:n], CODE)
    m = mod.Machine(Image(code))
    m.regs[mod.RAX] = DEST
    m.regs[mod.RCX] = SRC
    m.zf = zf
    m.sf = m.cf = m.of = m.pf = True
    nxt = m.step(row)
    return m, row, nxt


class Cmov32Test(unittest.TestCase):
    def test_false_condition_preserves_full_register(self):
        # 0f 44 c1 : cmove eax, ecx -- ZF=0, not taken
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('0f44c1'), zf=False)
                self.assertEqual(row.op, 'cmov')
                self.assertEqual(nxt, CODE + 3)
                self.assertEqual(m.regs[mod.RAX], DEST)
                self.assertEqual(m.regs[mod.RCX], SRC)

    def test_true_condition_zero_extends(self):
        # 0f 44 c1 : cmove eax, ecx -- ZF=1, taken
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('0f44c1'), zf=True)
                self.assertEqual(m.regs[mod.RAX], SRC & 0xFFFFFFFF)

    def test_false_condition_16bit_preserves(self):
        # 66 0f 44 c1 : cmove ax, cx -- ZF=0, not taken
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('660f44c1'), zf=False)
                self.assertEqual(m.regs[mod.RAX], DEST)

    def test_true_condition_16bit_keeps_upper(self):
        # 66 0f 44 c1 : cmove ax, cx -- ZF=1, taken
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('660f44c1'), zf=True)
                self.assertEqual(m.regs[mod.RAX],
                                 (DEST & ~0xFFFF) | (SRC & 0xFFFF))

    def test_64bit_both_ways(self):
        # 48 0f 44 c1 : cmove rax, rcx
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, _, _ = run(mod, bytes.fromhex('480f44c1'), zf=False)
                self.assertEqual(m.regs[mod.RAX], DEST)
                m, _, _ = run(mod, bytes.fromhex('480f44c1'), zf=True)
                self.assertEqual(m.regs[mod.RAX], SRC)


if __name__ == '__main__':
    unittest.main()
