import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import realloc_insert_5d90f50_115 as m

class T(unittest.TestCase):
    def test_size_read_at_qword_width(self):
        self.assertEqual(m.new_capacity_for_size(1 << 64), 1)
        self.assertEqual(m.new_capacity_for_size(-1), m.MAX_ELEMENTS)
        with self.assertRaises(m.LengthError):
            m.new_capacity_for_size((1 << 64) + m.MAX_ELEMENTS)
    def test_allocation_bytes_wraps(self):
        self.assertEqual(m.allocation_bytes(-1), (1 << 64) - 8)
    def test_ordinary_sizes_unchanged(self):
        self.assertEqual(m.new_capacity_for_size(0), 1)
        self.assertEqual(m.new_capacity_for_size(3), 6)
        self.assertEqual(m.insert_grow([1, 2], 1, 9), ([1, 9, 2], 4, True))
if __name__ == '__main__':
    unittest.main()
