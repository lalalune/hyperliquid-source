import importlib.util, unittest
from pathlib import Path
spec = importlib.util.spec_from_file_location("tracer_iterator_seek115", Path(__file__).resolve().parents[1] / "tools" / "tracer_iterator_seek115.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_wide_spelling_already_set_not_changed(self):
        self.assertEqual(m.set_payload_map((1 << 64) | 1, 0), (1, False))
        self.assertEqual(m.set_payload_map((1 << 65) | 0b100, 2), (0b100, False))
        self.assertEqual(m.set_payload_map(-1, 0), ((1 << 64) - 1, False))
    def test_ordinary_set_and_unchanged(self):
        self.assertEqual(m.set_payload_map(0, 2), (0b100, True))
        self.assertEqual(m.set_payload_map(0b100, 2), (0b100, False))
        self.assertEqual(m.set_payload_map(1 << 64, 0), (1, True))
if __name__ == "__main__":
    unittest.main()
