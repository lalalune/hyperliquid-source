import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import table_entry_8ce30_115 as mod
class Run684(unittest.TestCase):
    def test_null_end_refuses(self):
        with self.assertRaises(ValueError):
            mod.table_entry({"table_begin_0x988": [111, 222],
                             "table_end_0x990": None}, 1)
    def test_well_formed_control(self):
        self.assertIsNone(mod.table_entry(
            {"table_begin_0x988": None, "table_end_0x990": None}, 0))
        begin = [111, 222]
        self.assertEqual(mod.table_entry(
            {"table_begin_0x988": begin,
             "table_end_0x990": list(begin)}, 1), 222)
if __name__ == "__main__":
    unittest.main()
