import unittest
import node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site as m


class TestSleb128TenByteNegative(unittest.TestCase):
    def test_int64_min_ten_byte_sleb128(self):
        # Canonical 10-byte SLEB128 for -(1 << 63) = -9223372036854775808
        raw = bytes([0x80] * 9 + [0x7F])
        val, nxt = m._leb(raw, 0, True)
        self.assertEqual(val, -(1 << 63))
        self.assertEqual(nxt, 10)

    def test_neg_2p62_minus_1_ten_byte_sleb128(self):
        # Canonical 10-byte SLEB128 for -(1 << 62) - 1
        raw = bytes([0xFF] * 8 + [0xBF, 0x7F])
        val, nxt = m._leb(raw, 0, True)
        self.assertEqual(val, -(1 << 62) - 1)
        self.assertEqual(nxt, 10)

    def test_int64_max_and_small_values(self):
        raw_max = bytes([0xFF] * 9 + [0x00])
        self.assertEqual(m._leb(raw_max, 0, True), ((1 << 63) - 1, 10))
        self.assertEqual(m._leb(bytes([0x7F]), 0, True), (-1, 1))
        self.assertEqual(m._leb(bytes([0x00]), 0, True), (0, 1))

    def test_out_of_range_and_noncanonical_still_rejected(self):
        # -(1 << 63) - 1 escapes i64
        with self.assertRaises(ValueError):
            m._leb(bytes([0xFF] * 8 + [0x7F, 0x7E]), 0, True)
        # +(1 << 63) escapes i64
        with self.assertRaises(ValueError):
            m._leb(bytes([0x80] * 9 + [0x01]), 0, True)
        # Non-canonical 10-byte encoding of -1
        with self.assertRaises(ValueError):
            m._leb(bytes([0xFF] * 9 + [0x7F]), 0, True)


if __name__ == "__main__":
    unittest.main()
