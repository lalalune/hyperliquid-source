import unittest
import foundation_ehframe_cie_census as m


class TestFoundationEhframeSleb128(unittest.TestCase):
    def test_int64_min_ten_byte_sleb128(self):
        self.assertEqual(m.sleb(bytes([0x80] * 9 + [0x7F]), 0), (-(1 << 63), 10))
        self.assertEqual(m.sleb(bytes([0xFF] * 8 + [0xBF, 0x7F]), 0), (-(1 << 62) - 1, 10))

    def test_signed_positive_overflow_rejected(self):
        with self.assertRaises(m.CheckError):
            m.sleb(bytes([0x80] * 9 + [0x01]), 0)

    def test_int64_max_and_uint64_max_valid(self):
        self.assertEqual(m.sleb(bytes([0xFF] * 9 + [0x00]), 0), ((1 << 63) - 1, 10))
        self.assertEqual(m.uleb(bytes([0xFF] * 9 + [0x01]), 0), ((1 << 64) - 1, 10))


if __name__ == "__main__":
    unittest.main()
