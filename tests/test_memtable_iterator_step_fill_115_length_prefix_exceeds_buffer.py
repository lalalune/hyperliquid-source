import importlib.util, os, pathlib, unittest
TOOL = "memtable_iterator_step_fill_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        with self.assertRaises(ValueError):
            m.parse_length_prefix(b"\x05ab")
    def test_control(self):
        self.assertEqual(m.parse_length_prefix(b"\x02ab"), (1, 2))

if __name__ == "__main__":
    unittest.main()
