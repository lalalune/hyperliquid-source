import importlib.util, os, pathlib, unittest
TOOL = "group_stamp_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_rebound_mask_foreign_width(self):
        old = m.MASK
        try:
            m.MASK = 0xFF
            self.assertEqual(m.max_stamp([[0x1234]], 1), 0x1234)
            self.assertTrue(m.has_zero_stamp([[1 << 64]], 1))
        finally:
            m.MASK = old
    def test_control(self):
        self.assertEqual(m.max_stamp([[5, 9], [3]], 2), 9)
        self.assertFalse(m.has_zero_stamp([[5]], 1))
        self.assertEqual(m.apply_group_stamp(1, [[7]], 0, 0)["path"], "max")
if __name__ == "__main__": unittest.main()
