import importlib.util, os, pathlib, unittest
TOOL = "enum_registries_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_a_control(self):
        self.assertEqual(m.parse(13, "kZSTD"), 7)
        self.assertIsNone(m.parse(13, "kNope"))
    def test_z_surrogate_name(self):
        with self.assertRaises(ValueError):
            m.parse(13, "kZSTD\ud800")
if __name__ == "__main__":
    unittest.main()
