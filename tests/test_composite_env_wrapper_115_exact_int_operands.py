import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import composite_env_wrapper_115 as m


class _I(int):
    def __and__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.selector_is_atomic(value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.ControlBlock(use=value).counts
            with self.assertRaises(ValueError, msg=repr(value)):
                m.ControlBlock(weak=value).counts
            with self.assertRaises(ValueError, msg=repr(value)):
                m.SharedPtr(None, m.ControlBlock(use=value)).copy()
            with self.assertRaises(ValueError, msg=repr(value)):
                m.SharedPtr(None, m.ControlBlock(use=2, weak=value)).release()
            with self.assertRaises(ValueError, msg=repr(value)):
                m.dispose_tail(m.ControlBlock(weak=value))

    def test_well_formed_preserved(self):
        self.assertTrue(m.selector_is_atomic(0x100))
        self.assertFalse(m.selector_is_atomic(1))
        self.assertEqual(m.ControlBlock(use=1, weak=1).counts, 0x100000001)
        ptr = m.SharedPtr(None, m.ControlBlock())
        ptr.copy()
        self.assertEqual(ptr.control.use, 2)
        ptr.control.use = 1
        self.assertEqual(ptr.release(), ["dispose", "destroy"])


if __name__ == "__main__":
    unittest.main()
