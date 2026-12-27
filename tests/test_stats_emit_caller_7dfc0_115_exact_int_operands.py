import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import stats_emit_caller_7dfc0_115 as m


class _I(int):
    def __and__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.log_dispatch(value, m.LoggerSink(0), "fmt", "f")
            with self.assertRaises(ValueError, msg=repr(value)):
                m.log_dispatch(5, m.LoggerSink(value), "fmt", "f")

    def test_well_formed_preserved(self):
        sink = m.LoggerSink(2)
        m.log_dispatch(5, sink, "fmt", "f")
        self.assertEqual(sink.calls, [("level5", "fmt", ("f",))])
        sink = m.LoggerSink(0x102)
        m.log_dispatch(0x103, sink, "fmt", "f")
        self.assertEqual(sink.calls, [("general", 3, "fmt", ("f",))])
        sink = m.LoggerSink(4)
        m.log_dispatch(3, sink, "fmt", "f")
        self.assertEqual(sink.calls, [])


if __name__ == "__main__":
    unittest.main()
