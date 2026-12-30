import importlib.util, os, pathlib, unittest
TOOL = "chunked_array_teardown_triplet_5a200_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_negative_cursor_wraps_unsigned(self):
        self.assertEqual(m.visited_slot_count(-1, 0), 0)
    def test_control(self):
        self.assertEqual(m.visited_slot_count(2, 5), 4)
        self.assertEqual(m.visited_slot_count(5, 2), 0)
if __name__ == "__main__":
    unittest.main()
