import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import holder_teardown_511b0_115 as m

def make_holder(ptr_count):
    record = {"inline_items": [], "heap_items": [], "inline_count": 0,
              "ptrs_inline": [None] * 8, "ptrs_heap": [],
              "ptr_count": ptr_count}
    holder = {"records": [record], "phase2_inline": [], "phase2_heap": [],
              "phase2_count": 1 << 64, "phase3_inline": [], "phase3_heap": [],
              "phase3_count": 0, "tail_scalar": None}
    return holder, record

class PtrCount(unittest.TestCase):
    def test_wide_zero_cleared(self):
        holder, record = make_holder(1 << 64)
        self.assertEqual(m.teardown_holder(holder), [])
        self.assertEqual(record["ptr_count"], 0)
        self.assertEqual(holder["phase2_count"], 0)
    def test_nonzero_cleared(self):
        holder, record = make_holder(0)
        m.teardown_holder(holder)
        self.assertEqual(record["ptr_count"], 0)

if __name__ == "__main__":
    unittest.main()
