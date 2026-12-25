import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lu_blockreg as m


class TestSleb128SignExtension(unittest.TestCase):
    def test_decodes_10byte_negative_i64_values(self):
        val, pos = m._leb(bytes([0x80] * 9 + [0x7F]), 0, True)
        self.assertEqual(val, -(1 << 63))
        self.assertEqual(pos, 10)

    def test_rejects_out_of_range_10byte_sleb128(self):
        with self.assertRaises(ValueError):
            m._leb(bytes([0x80] * 9 + [0x7E]), 0, True)


if __name__ == "__main__":
    unittest.main()
