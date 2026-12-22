import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_helper115 as m


class _I(int):
    def __and__(self, other):
        return 0


class TraceOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for timestamp, type_ in ((True, 1), (1, True), (_I(5), 1),
                                 (1, _I(5)), ("x", 1), (1, "1"),
                                 (1.0, 1), (1, None)):
            with self.assertRaises(
                    ValueError, msg=repr((timestamp, type_))):
                m.Trace(timestamp, type_)

    def test_well_formed_preserved(self):
        trace = m.Trace(0x0102030405060708, 0x105, b"p")
        self.assertEqual(trace.timestamp, 0x0102030405060708)
        # Type byte wrap preserved; wide timestamp stored as given
        # (encode_trace masks it to u64).
        self.assertEqual(trace.type, 5)
        self.assertEqual(m.Trace((1 << 64) + 1, 1).timestamp,
                         (1 << 64) + 1)
        self.assertEqual(m.Trace().timestamp, 0)


if __name__ == "__main__":
    unittest.main()
