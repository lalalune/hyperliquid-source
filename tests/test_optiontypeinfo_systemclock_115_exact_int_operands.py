import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import optiontypeinfo_systemclock_115 as m


class _I(int):
    def __and__(self, other):
        return 0
    def __or__(self, other):
        return 0


class ExactIntOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for value in (True, _I(5), "5", 5.0, None):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.build_record(value, 0, 0)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.build_record(0, value, 0)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.build_record(0, 0, value)
            with self.assertRaises(ValueError, msg=repr(value)):
                m.status_move(m.Status(), m.Status(code=value))
            with self.assertRaises(ValueError, msg=repr(value)):
                m.CountedBase(use=value).packed()

    def test_well_formed_preserved(self):
        rec = m.build_record((1 << 32) + 7, -1, 0x103)
        self.assertEqual(rec["+0x00"], 7)
        self.assertEqual(rec["+0xac"], 0xFFFFFFFF)
        self.assertEqual(rec["+0xb0"], 0x503)
        dst = m.status_move(m.Status(), m.Status(code=0x103, subcode=2))
        self.assertEqual((dst.code, dst.subcode), (3, 2))
        self.assertEqual(m.CountedBase(use=1, weak=1).packed(), 0x100000001)


if __name__ == "__main__":
    unittest.main()
