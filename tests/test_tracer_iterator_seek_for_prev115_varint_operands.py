import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_iterator_seek_for_prev115 as m


class _I(int):
    def __and__(self, other):
        return 0


class VarintOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.encode_varint32(value)

    def test_well_formed_preserved(self):
        self.assertEqual(m.encode_varint32(0), b"\x00")
        self.assertEqual(m.encode_varint32(300), b"\xac\x02")
        self.assertEqual(m.encode_varint32((1 << 32) + 1), b"\x01")
        self.assertEqual(m.encode_varint32(-1),
                         b"\xff\xff\xff\xff\x0f")


if __name__ == "__main__":
    unittest.main()
