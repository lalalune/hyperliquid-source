import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_multiget115 as m


class _I(int):
    def __and__(self, other):
        return 0


class TraceStatusOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for code in (True, _I(1), 1.0, "x", None):
            with self.assertRaises(ValueError, msg=repr(code)):
                m.Status(code)
        for kw in ({"timestamp": True}, {"timestamp": _I(5)},
                   {"type_": _I(5)}, {"payload_map": _I(5)},
                   {"timestamp": 1.0}, {"type_": "1"},
                   {"payload_map": None}):
            with self.assertRaises(ValueError, msg=repr(kw)):
                m.Trace(**kw)

    def test_well_formed_preserved(self):
        self.assertTrue(m.Status().ok())
        self.assertEqual(m.Status(1, b"x").code, 1)
        tr = m.Trace(timestamp=(1 << 64) + 5, type_=0x105,
                     payload_map=(1 << 64) + 7, payload=b"p")
        self.assertEqual((tr.timestamp, tr.type, tr.payload_map),
                         (5, 5, 7))


if __name__ == "__main__":
    unittest.main()
