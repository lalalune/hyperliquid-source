import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import record_vector_destructor_59e00_115 as mod
class Run684(unittest.TestCase):
    def test_null_buffer_nonempty_refuses(self):
        rec = mod.empty_record(); rec["inlined"] = {"0x2f8": 1}
        with self.assertRaises(ValueError):
            mod.destroy_vector([rec], None)
        with self.assertRaises(ValueError):
            mod.string_vector([{"inline": False, "capacity": 10}], None)
        with self.assertRaises(ValueError):
            mod.shared_vector([1], None)
    def test_well_formed_control(self):
        self.assertEqual(mod.destroy_vector([], None), [])
        rec = mod.empty_record(); rec["inlined"] = {"0x2f8": 1}
        out = mod.destroy_vector([rec], 0x300)
        self.assertIn(("release", "0x2f8", "destroy"), out)
        self.assertEqual(out[-1], ("free_outer_buffer", 0x300))
if __name__ == "__main__":
    unittest.main()
