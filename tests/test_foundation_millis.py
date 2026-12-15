"""Exact-operand controls for the shared #115 disassembly export decoder."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

from foundation_millis import decode_export

OUTPUT = "  1:\t90 \tnop\n  2:\tc3 \tret\n"
BODY = b'\x90\xc3'


class LyingOutput(str):
    def splitlines(self):
        return ["  1:\t90 \tnop", "  2:\tc3 \tret"]


class DecodeExportExactOperands(unittest.TestCase):
    def test_exact_operands_decode(self):
        self.assertEqual(decode_export(OUTPUT, 1, 3, BODY), {1: b'\x90', 2: b'\xc3'})

    def test_empty_extent_at_zero_decodes(self):
        self.assertEqual(decode_export('', 0, 0, b''), {})

    def test_bool_and_float_bounds_refused(self):
        for start, end in [(True, 3), (1, True), (1.0, 3), (1, 3.0)]:
            with self.subTest(start=start, end=end):
                with self.assertRaises(ValueError):
                    decode_export(OUTPUT, start, end, BODY)

    def test_mutable_body_refused(self):
        for body in [bytearray(BODY), memoryview(BODY)]:
            with self.subTest(body=type(body).__name__):
                with self.assertRaises(ValueError):
                    decode_export(OUTPUT, 1, 3, body)

    def test_output_subclass_refused(self):
        with self.assertRaises(ValueError):
            decode_export(LyingOutput('garbage'), 1, 3, BODY)

    def test_negative_or_reversed_extent_refused(self):
        for start, end in [(-5, -5), (-1, 1), (3, 1)]:
            with self.subTest(start=start, end=end):
                with self.assertRaises(ValueError):
                    decode_export('', start, end, b'')


if __name__ == '__main__':
    unittest.main()
