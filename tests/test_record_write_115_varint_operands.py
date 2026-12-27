import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import record_write_115 as m


class _I(int):
    def __and__(self, other):
        return 0


class VarintOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.encode_varint32(value)

    def test_decode_malformed_refused(self):
        for pos, limit in ((-1, None), (-1, 4), (True, None), (0, -1),
                           (0, True), ("0", None), (0, 4.0)):
            with self.assertRaises(ValueError, msg=repr((pos, limit))):
                m.decode_varint32(b"\xac\x02", pos, limit)
        self.assertEqual(m.decode_varint32(b"\xac\x02", 0), (300, 2))
        self.assertEqual(m.decode_varint32(b"\xac\x02", 2), None)

    def test_well_formed_preserved(self):
        self.assertEqual(m.encode_varint32(0), b"\x00")
        self.assertEqual(m.encode_varint32(300), b"\xac\x02")
        self.assertEqual(m.encode_varint32((1 << 32) + 1), b"\x01")
        self.assertEqual(m.encode_varint32(-1),
                         b"\xff\xff\xff\xff\x0f")


if __name__ == "__main__":
    unittest.main()
