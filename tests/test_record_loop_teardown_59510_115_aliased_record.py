import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import record_loop_teardown_59510_115 as mod
class Run684(unittest.TestCase):
    def test_aliased_record_refuses(self):
        rec = [("heap", 10)] + [("short",)] * 10
        with self.assertRaises(ValueError):
            mod.record_loop_teardown(
                {"records": [rec, rec], "buffer_size": 0x1d8 * 2})
    def test_well_formed_control(self):
        rec = [("heap", 10)] + [("short",)] * 10
        out = mod.record_loop_teardown(
            {"records": [rec, list(rec)], "buffer_size": 0x1d8 * 2})
        frees = [o for o in out if "free_string" in o]
        self.assertEqual(frees, [(0, 0, "free_string", 11),
                                 (1, 0, "free_string", 11)])
if __name__ == "__main__":
    unittest.main()
