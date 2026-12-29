import importlib.util, os, pathlib, unittest
TOOL = "span_count_predicate_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.span_count_predicate({0x00: 0, 0x08: 0, 0x10: 0, 0x18: 1})
    def test_control(self):
        self.assertEqual(m.span_count_predicate({0x00: 0, 0x08: 0, 0x10: 0}), 1)
        self.assertEqual(m.loop_steps(0, 0x180), 1)

if __name__ == "__main__":
    unittest.main()
