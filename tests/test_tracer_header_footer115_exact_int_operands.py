import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_header_footer115 as m


class _I(int):
    def __and__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.Trace(timestamp=value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.Trace(type_=value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.FakeClock(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.Tracer(None, sampling_period=value)
        trace = m.Trace(timestamp=1, type_=2, payload=b"x")
        trace.timestamp = True
        with self.assertRaises(ValueError):
            m.encode_trace(trace)

    def test_well_formed_preserved(self):
        trace = m.Trace(timestamp=(1 << 64) + 7, type_=0x103,
                        payload_map=-1, payload=b"x")
        self.assertEqual((trace.timestamp, trace.type, trace.payload_map),
                         (7, 3, (1 << 64) - 1))
        self.assertEqual(m.FakeClock(-1).now_micros(), (1 << 64) - 1)
        self.assertEqual(len(m.encode_trace(m.Trace(1, 2, 0, b"x"))), 14)


if __name__ == "__main__":
    unittest.main()
