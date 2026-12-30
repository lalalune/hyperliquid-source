import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import systemclock_wrapper_vtable_115 as m


class _I(int):
    def __and__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m._u64(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m._i64(value)
        clock = m.EmulatedSystemClock(base_epoch_seconds=True)
        clock.frozen = True
        with self.assertRaises(ValueError):
            clock.call_slot(24)

    def test_well_formed_preserved(self):
        self.assertEqual(m._u64((1 << 64) + 7), 7)
        self.assertEqual(m._u64(-1), (1 << 64) - 1)
        self.assertEqual(m._i64(-1), -1)
        self.assertEqual(m._i64(1 << 63), -(1 << 63))


if __name__ == "__main__":
    unittest.main()
