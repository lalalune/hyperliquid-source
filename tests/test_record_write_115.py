#!/usr/bin/env python3
import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "record_write_115", os.path.join(ROOT, "tools", "record_write_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


class NegativeOffsetTest(unittest.TestCase):
    def test_positive_offsets_unchanged(self):
        self.assertEqual(mod.decode_varint32(b"\x05\x07", 0), (5, 1))
        self.assertEqual(mod.parse_key_length(b"\x05\x07", 1), (7, 2))
        self.assertEqual(mod.parse_length_prefix(b"\x05\x07", 0), (5, 1))

    def test_negative_offsets_fail_like_out_of_range(self):
        buf = b"\x05\x07"
        self.assertIsNone(mod.decode_varint32(buf, -1))
        self.assertIsNone(mod.parse_key_length(buf, -1))
        self.assertIsNone(mod.parse_length_prefix(buf, -2))


class StatusLengthTest(unittest.TestCase):
    def test_full_status_records_unchanged(self):
        status = bytearray(16)
        mod.write_status(status, 1)
        self.assertEqual(status[0], 1)
        dst, src = bytearray(16), bytearray(16)
        src[0] = 9
        mod.move_record(dst, src)
        self.assertEqual(dst[0], 9)

    def test_write_status_refuses_short_record(self):
        status = bytearray(4)
        with self.assertRaises(ValueError):
            mod.write_status(status, 1)
        self.assertEqual(len(status), 4)

    def test_move_record_refuses_short_records(self):
        for dst, src in ((bytearray(4), bytearray(16)),
                         (bytearray(16), bytearray(4))):
            sizes = (len(dst), len(src))
            with self.assertRaises(ValueError):
                mod.move_record(dst, src)
            self.assertEqual((len(dst), len(src)), sizes)


if __name__ == "__main__":
    unittest.main()
