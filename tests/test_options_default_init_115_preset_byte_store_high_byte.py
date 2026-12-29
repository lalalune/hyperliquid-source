import importlib.util, os, pathlib, unittest
TOOL = "options_default_init_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        opts = m.default_init(); opts[0x220] = 0x1234
        self.assertEqual(m.apply_preset(opts)[0x220], 0x1200)
    def test_control(self):
        self.assertEqual(m.apply_preset(m.default_init())[0x220], 0xFF00)

if __name__ == "__main__":
    unittest.main()
