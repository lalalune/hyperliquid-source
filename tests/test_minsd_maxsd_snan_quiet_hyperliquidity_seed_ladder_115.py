#!/usr/bin/env python3
"""MINSD/MAXSD signalling-NaN second operand in the hyperliquidity
seed/ladder #115 emulators.

Both tools decoded F2 0F 5D / F2 0F 5F (minsd/maxsd) and returned the
second operand bit-for-bit when the comparison was unordered, so a
signalling NaN source came back still signalling.  The processor
quiets it (bit 51 set), keeping sign and payload.
"""
import importlib.util
import pathlib
import struct
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
UPPER = 0x1122334455667788
ONE = 0x3FF0000000000000
TWO = 0x4000000000000000


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('hyperliquidity_seed_115'),
           _load('hyperliquidity_ladder_115'))


class _Image:
    def __init__(self, data):
        self.data = data


def minmax(module, opcode, left, right):
    # f2 0f 5d c1 = minsd xmm0, xmm1; f2 0f 5f c1 = maxsd xmm0, xmm1
    code = bytes([0xF2, 0x0F, opcode, 0xC1])
    mach = module.Machine(_Image(code))
    mach.xmm[0] = struct.pack('<QQ', left, UPPER)
    mach.xmm[1] = struct.pack('<QQ', right, 0)
    insn = module.cpu.decode(code, 0, 0x1000)
    mach.two_byte(insn, insn.key, 32, 0, 0x1000)
    return struct.unpack('<QQ', mach.xmm[0])


class MinsdMaxsdSnanQuietTest(unittest.TestCase):
    def test_snan_second_operand_is_quieted(self):
        for m in MODULES:
            for opcode in (0x5D, 0x5F):
                with self.subTest(m=m.__name__, opcode=opcode):
                    self.assertEqual(
                        minmax(m, opcode, ONE, 0x7FF4000000000001),
                        (0x7FFC000000000001, UPPER))
                    # Sign and payload survive the quieting.
                    self.assertEqual(
                        minmax(m, opcode, ONE, 0xFFF4000000001234),
                        (0xFFFC000000001234, UPPER))

    def test_qnan_second_operand_unchanged(self):
        for m in MODULES:
            for opcode in (0x5D, 0x5F):
                with self.subTest(m=m.__name__, opcode=opcode):
                    self.assertEqual(
                        minmax(m, opcode, ONE, 0xFFF8000000001234),
                        (0xFFF8000000001234, UPPER))

    def test_ordered_and_first_operand_nan_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                self.assertEqual(minmax(m, 0x5D, TWO, ONE), (ONE, UPPER))
                self.assertEqual(minmax(m, 0x5F, TWO, ONE), (TWO, UPPER))
                self.assertEqual(minmax(m, 0x5D, ONE, TWO), (ONE, UPPER))
                self.assertEqual(minmax(m, 0x5F, ONE, TWO), (TWO, UPPER))
                # A NaN first operand yields the second operand; equal
                # zeroes of opposite sign yield the second operand too.
                self.assertEqual(
                    minmax(m, 0x5D, 0x7FF4000000000001, ONE), (ONE, UPPER))
                self.assertEqual(
                    minmax(m, 0x5F, 0x7FF4000000000001, ONE), (ONE, UPPER))
                self.assertEqual(
                    minmax(m, 0x5D, 0, 0x8000000000000000),
                    (0x8000000000000000, UPPER))
                self.assertEqual(
                    minmax(m, 0x5F, 0x8000000000000000, 0), (0, UPPER))


if __name__ == '__main__':
    unittest.main()
