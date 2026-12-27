import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sibling_driver_115 as m

def drive_with(counter):
    outer = {"inner": {}, "counter": counter, "first_flag": 0, "flag": 0}
    collection = {"dispatch_object": {"slot": m.DEFAULT_SLOT},
                  "lazy": {"inner": None, "cb_arg": 0, "flag": 0}}
    result = m.drive(outer, collection, None,
                     lambda *a: None, lambda *a: None,
                     lambda *a: None, lambda *a: None, lambda *a: None)
    return result, outer

class T(unittest.TestCase):
    def test_counter_wraps_signed(self):
        result, outer = drive_with(0x7FFFFFFF)
        self.assertEqual(result, 1)
        self.assertEqual(outer["counter"], -(2**31))
    def test_counter_to_one_sets_first_flag(self):
        _result, outer = drive_with(0)
        self.assertEqual((outer["counter"], outer["first_flag"]), (1, 1))

if __name__ == "__main__":
    unittest.main()
