import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import delegate_vtable_115 as m
class T(unittest.TestCase):
    def test_wide_unwrap_spelling_continues_walk(self):
        self.assertEqual(m.unwrap_chain([m.SLOT98_UNWRAP_SCW + (1 << 64), 0x1234]), 0x1234)
    def test_wide_terminal_wraps(self):
        self.assertEqual(m.unwrap_chain([0x1234 + (1 << 64)]), 0x1234)
        self.assertEqual(m.unwrap_chain([m.SLOT98_UNWRAP_SCW] * 10), m.SLOT98_UNWRAP_SCW)
        self.assertIsNone(m.unwrap_chain([]))
if __name__ == "__main__":
    unittest.main()
