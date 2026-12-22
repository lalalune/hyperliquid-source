import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_get115 as m


class _I(int):
    def __and__(self, other):
        return 0


class VarintOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.encode_varint32(value)
        for payload_map, payload_type in ((True, 2), (0, True),
                                          (_I(8), 3), (0, _I(3)),
                                          ("0", 2), (0, "3")):
            with self.assertRaises(
                    ValueError, msg=repr((payload_map, payload_type))):
                m.set_payload_map(payload_map, payload_type)

    def test_well_formed_preserved(self):
        self.assertEqual(m.encode_varint32(0), b"\x00")
        self.assertEqual(m.encode_varint32(300), b"\xac\x02")
        # u32 wrap and mod-64 bts index preserved.
        self.assertEqual(m.encode_varint32((1 << 32) + 1), b"\x01")
        self.assertEqual(m.encode_varint32(-1),
                         b"\xff\xff\xff\xff\x0f")
        self.assertEqual(m.set_payload_map(0, 2), (4, True))
        self.assertEqual(m.set_payload_map(4, 2), (4, False))
        self.assertEqual(m.set_payload_map(0, 65), (2, True))


if __name__ == "__main__":
    unittest.main()
