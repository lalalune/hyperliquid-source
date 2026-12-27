import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import refresh_callee_8a0_115 as m

class TestProduce80Default(unittest.TestCase):
    def test_default_matches_explicit_minus_one(self):
        default = m.fill_snapshot(0, 1000, "cache", 0x1234, 7, 0, 0)
        explicit = m.fill_snapshot(0, 1000, "cache", 0x1234, 7, 0, 0,
                                   produce80=-1)
        self.assertEqual(default["produce80"], (1 << 64) - 1)
        self.assertEqual(default["produce80"], explicit["produce80"])
        self.assertEqual(default["produce88"], 0)

if __name__ == "__main__":
    unittest.main()
