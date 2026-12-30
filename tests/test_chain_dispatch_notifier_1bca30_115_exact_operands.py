import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import chain_dispatch_notifier_1bca30_115 as m

SLOTS = [m.EXPECTED_SLOT, 0x1111, 0x2222, 0x3333, 0x4444]


class ExactOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for bad in (True, 1.0, "4096", None, b"x"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                m.dispatch(SLOTS, b"tag", 7, bad, 0x5000)
            with self.assertRaises(ValueError, msg=repr(bad)):
                m.dispatch(SLOTS, b"tag", 7, 0x4000, bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                m.caller_once(True, SLOTS, b"tag", 7, bad, 0x5000)

    def test_well_formed_preserved(self):
        trace = m.dispatch(SLOTS, b"tag", 7, 0x4000, 0x5000)
        self.assertIn(("deliver", 0x4000, 0x5000,
                       {"data": trace[2][1], "size": len(trace[2][1])}), trace)
        self.assertEqual(trace[-1], ("return", 0x4000))
        self.assertEqual(
            m.caller_once(True, SLOTS, b"tag", 7, 0x4000, 0x5000),
            [("header_write", 0x4000, (11, 0, 0)),
             ("call_60d52f0",), ("return", 0x4000)])


if __name__ == "__main__":
    unittest.main()
