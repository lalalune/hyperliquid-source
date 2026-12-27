import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import delegate_vtable_115 as m


class _I(int):
    def __and__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (_I(1), "1", 1.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.set_option(1, value, "opt")
            with self.assertRaises(ValueError, msg=repr(value)):
                m.emulated_clock_now(value, 100, 5)

    def test_well_formed_preserved(self):
        self.assertEqual(m.set_option(1, True, "opt"), ("forward",))
        self.assertEqual(m.set_option(1, 0, "opt"),
                         ("error", "Option not changeable: opt"))
        self.assertEqual(m.set_option(0, 0, "opt"), ("forward",))
        self.assertEqual(m.emulated_clock_now(True, 100, 5), 5)
        self.assertEqual(m.emulated_clock_now(0x100, 100, 5), 105)
        self.assertEqual(m.emulated_clock_now(False, 100, 5), 105)


if __name__ == "__main__":
    unittest.main()
