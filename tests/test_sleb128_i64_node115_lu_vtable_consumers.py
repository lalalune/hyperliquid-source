import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lu_vtable_consumers as m


class TestSleb128SignExtension(unittest.TestCase):
    def test_decodes_10byte_negative_i64_values(self):
        # -(1 << 63) = -9223372036854775808 (minimal 10-byte SLEB128)
        raw_min = bytes([0x80] * 9 + [0x7F])
        val, pos = m._leb(raw_min, 0, True)
        self.assertEqual(val, -(1 << 63))
        self.assertEqual(pos, 10)
        # -(1 << 62) - 1 = -4611686018427387905
        raw_edge = bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBF, 0x7F])
        val2, pos2 = m._leb(raw_edge, 0, True)
        self.assertEqual(val2, -(1 << 62) - 1)
        self.assertEqual(pos2, 10)

    def test_rejects_out_of_range_10byte_sleb128(self):
        # 0x7E final byte overflows i64 below -2^63
        with self.assertRaises(ValueError):
            m._leb(bytes([0x80] * 9 + [0x7E]), 0, True)


if __name__ == "__main__":
    unittest.main()
