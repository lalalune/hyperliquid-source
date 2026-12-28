import importlib.util, os, pathlib, unittest
TOOL = "default_name_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect_rebound_global_text(self):
        saved = (m.GLOBAL_TEXT, m.GLOBAL_LEN)
        m.GLOBAL_TEXT = b"xxxxxxx"; m.GLOBAL_LEN = 3
        try:
            self.assertTrue(m.is_default_name(b"nullptr", 7))
            self.assertTrue(m.matcher_wrapper_decision(0, 2, (b"nullptr", 7), (b"x", 1)))
        finally:
            m.GLOBAL_TEXT, m.GLOBAL_LEN = saved
    def test_control(self):
        self.assertTrue(m.is_default_name(b"nullptr", 7))
        self.assertFalse(m.is_default_name(b"nullptx", 7))
        self.assertFalse(m.is_default_name(b"nullptr", 6))
if __name__ == "__main__": unittest.main()
