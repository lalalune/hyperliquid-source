import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import registry_find_115 as m


class _I(int):
    def __and__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.Status(code=value).is_ok()
            control = m.SharedControl()
            control.use_count = value
            with self.assertRaises(ValueError, msg=repr(value)):
                control.acquire()
            control = m.SharedControl()
            control.weak_count = value
            with self.assertRaises(ValueError, msg=repr(value)):
                control.release()

    def test_well_formed_preserved(self):
        self.assertTrue(m.Status(code=0x100).is_ok())
        self.assertFalse(m.Status(code=1).is_ok())
        control = m.SharedControl()
        control.acquire()
        self.assertEqual(control.use_count, 2)
        control.use_count = 1
        control.release()
        self.assertTrue(control.destroyed)


if __name__ == "__main__":
    unittest.main()
