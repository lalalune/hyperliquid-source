"""Descriptor-qword regression tests for the node #115
MessagePack string writer model
(tools/msgpack_write_str_cf5d0_115.py, routine 0x57cf5d0).

Capacity (+0x00) and length (+0x10) are native 64-bit qwords.
write_str re-reads them after Buffer() construction, so values
mutated in from Python must wrap modulo 2**64 exactly as the
qword in the descriptor would.
"""
import unittest

from tools.msgpack_write_str_cf5d0_115 import (
    MASK64,
    Buffer,
    pinned_growth,
    write_str,
)


class TestDescriptorQwords(unittest.TestCase):
    def test_capacity_2_to_64_is_qword_zero_and_grows(self):
        buf = Buffer(capacity=0)
        buf.capacity = 1 << 64
        out = write_str(buf, b"hi", pinned_growth(buf))
        self.assertEqual(out, (2, 0))
        self.assertEqual(buf.grow_requests, [(0, 1)])
        self.assertEqual(buf.capacity, 8)
        self.assertEqual(buf.length, 3)
        self.assertEqual(buf.bytes(), b"\xa2hi")

    def test_capacity_minus_one_is_huge_qword_and_does_not_grow(self):
        buf = Buffer(capacity=16, contents=b"PRE")
        buf.capacity = -1
        out = write_str(buf, b"xy", pinned_growth(buf))
        self.assertEqual(out, (2, 0))
        self.assertEqual(buf.grow_requests, [])
        self.assertEqual(buf.capacity, MASK64)
        self.assertEqual(buf.length, 6)
        self.assertEqual(buf.bytes(), b"PRE\xa2xy")

    def test_length_above_2_to_64_appends_at_wrapped_offset(self):
        buf = Buffer(capacity=16, contents=b"PRE")
        buf.length = (1 << 64) + 2
        out = write_str(buf, b"xy", pinned_growth(buf))
        self.assertEqual(out, (2, 0))
        self.assertEqual(buf.grow_requests, [])
        self.assertEqual(buf.length, 5)
        self.assertEqual(buf.bytes(), b"PR\xa2xy")

    def test_bool_descriptor_fields_still_rejected(self):
        for field in ("capacity", "length"):
            with self.subTest(field=field):
                buf = Buffer(capacity=16, contents=b"PRE")
                setattr(buf, field, True)
                with self.assertRaises(ValueError):
                    write_str(buf, b"xy", pinned_growth(buf))


if __name__ == "__main__":
    unittest.main()
