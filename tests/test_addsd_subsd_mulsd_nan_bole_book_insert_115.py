#!/usr/bin/env python3
"""ADDSD/SUBSD/MULSD NaN propagation in bole/book-insert #115 emulators.

Both tools decoded F2 0F 58/5C/59 but computed through host Python
floats.  When both operands are NaNs the host propagates the second
operand, while the processor returns the first (destination) NaN
quieted, keeping its sign and payload.  A lone NaN is likewise
returned quieted with sign/payload intact.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
UPPER = 0x1122334455667788
ONE = 0x3FF0000000000000
TWO = 0x4000000000000000
OPS = ((0x58, 'addsd'), (0x5C, 'subsd'), (0x59, 'mulsd'))


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('bole_index_writer_115'),
           _load('book_insert_ring_115'))


def run(module, opcode, left, right):
    # f2 0f <op> c1 = <op>sd xmm0, xmm1
    code = bytes([0xF2, 0x0F, opcode, 0xC1])
    row = module.decode(lambda va, n: code.ljust(n, b'\x90'), 0x1000)
    mach = module.Machine(None)
    mach.xmm[0] = left | UPPER << 64
    mach.xmm[1] = right
    mach.step(row)
    return mach.xmm[0] & ((1 << 64) - 1), mach.xmm[0] >> 64


class AddSubMulSdNanTest(unittest.TestCase):
    def test_both_nan_first_operand_wins_quieted(self):
        for m in MODULES:
            for opcode, name in OPS:
                with self.subTest(m=m.__name__, op=name):
                    # QNaN dest vs QNaN src: dest payload survives.
                    self.assertEqual(
                        run(m, opcode, 0x7FF8000000000001,
                            0x7FF8000000000002),
                        (0x7FF8000000000001, UPPER))
                    # SNaN dest vs QNaN src: dest quieted, not src.
                    self.assertEqual(
                        run(m, opcode, 0x7FF4000000000001,
                            0x7FF8000000000002),
                        (0x7FFC000000000001, UPPER))
                    # QNaN dest vs SNaN src: dest returned as-is.
                    self.assertEqual(
                        run(m, opcode, 0xFFF8000000000002,
                            0x7FF4000000000001),
                        (0xFFF8000000000002, UPPER))

    def test_lone_nan_quieted_sign_payload_kept(self):
        for m in MODULES:
            for opcode, name in OPS:
                with self.subTest(m=m.__name__, op=name):
                    self.assertEqual(
                        run(m, opcode, 0xFFF4000000001234, ONE),
                        (0xFFFC000000001234, UPPER))
                    self.assertEqual(
                        run(m, opcode, ONE, 0x7FF4000000001234),
                        (0x7FFC000000001234, UPPER))

    def test_finite_and_invalid_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                self.assertEqual(run(m, 0x58, ONE, TWO), (0x4008000000000000, UPPER))
                self.assertEqual(run(m, 0x5C, TWO, ONE), (ONE, UPPER))
                self.assertEqual(run(m, 0x59, TWO, TWO), (0x4010000000000000, UPPER))
                # inf + -inf and 0 * inf: indefinite QNaN.
                self.assertEqual(
                    run(m, 0x58, 0x7FF0000000000000, 0xFFF0000000000000),
                    (0xFFF8000000000000, UPPER))
                self.assertEqual(
                    run(m, 0x59, 0, 0x7FF0000000000000),
                    (0xFFF8000000000000, UPPER))


if __name__ == '__main__':
    unittest.main()
