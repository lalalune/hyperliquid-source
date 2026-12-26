import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import optiontypeinfo_systemclock_115 as m

class TestStatusBytes(unittest.TestCase):
    def test_wide_code_wraps(self):
        self.assertTrue(m.Status(code=256, subcode=512).is_empty())
        s = m.Status(code=0x103, subcode=0x104)
        self.assertEqual((s.code, s.subcode), (3, 4))
        self.assertFalse(m.Status(code=3).is_empty())

if __name__ == "__main__":
    unittest.main()
