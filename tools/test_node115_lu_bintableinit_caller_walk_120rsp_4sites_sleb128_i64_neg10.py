import unittest
import node115_lu_bintableinit_caller_walk_120rsp_4sites as m


class TestSleb128Group2(unittest.TestCase):
    def test_int64_min_and_neg_10byte_sleb128(self):
        self.assertEqual(m._leb(bytes([0x80] * 9 + [0x7F]), 0, True), (-(1 << 63), 10))
        self.assertEqual(m._leb(bytes([0xFF] * 8 + [0xBF, 0x7F]), 0, True), (-(1 << 62) - 1, 10))

    def test_int64_max_and_pos_overflow_rejected(self):
        self.assertEqual(m._leb(bytes([0xFF] * 9 + [0x00]), 0, True), ((1 << 63) - 1, 10))
        with self.assertRaises(ValueError):
            m._leb(bytes([0x80] * 9 + [0x01]), 0, True)

    def test_uint64_max_and_overflow(self):
        self.assertEqual(m._leb(bytes([0xFF] * 9 + [0x01]), 0, False), ((1 << 64) - 1, 10))
        with self.assertRaises(ValueError):
            m._leb(bytes([0x80] * 9 + [0x02]), 0, False)


if __name__ == "__main__":
    unittest.main()
