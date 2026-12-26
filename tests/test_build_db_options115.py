"""Tests for the node #115 rocksdb::BuildDBOptions model."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_db_options115 as db

class NativeWidthMaskTests(unittest.TestCase):
    def build(self, **mut_over):
        imm, mut = db.default_immutable(), db.default_mutable()
        mut.update(mut_over)
        return db.build_db_options(imm, mut)
    def test_out_of_range_values_wrap_to_native_width(self):
        out, _ev, _reg, img = self.build(max_background_jobs=2**31,
                                         max_subcompactions=2**32,
                                         max_total_wal_size=-1)
        self.assertEqual(out["max_background_jobs"], -(2**31))
        self.assertEqual(out["max_subcompactions"], 0)
        self.assertEqual(out["max_total_wal_size"], 2**64 - 1)
        self.assertEqual(len(img), db.SIZE_DBOPTIONS)
    def test_in_range_values_unchanged(self):
        out, _ev, _reg, _img = self.build(max_background_jobs=-1,
                                          max_subcompactions=3,
                                          max_total_wal_size=5)
        self.assertEqual(out["max_background_jobs"], -1)
        self.assertEqual(out["max_subcompactions"], 3)
        self.assertEqual(out["max_total_wal_size"], 5)
if __name__ == "__main__":
    unittest.main()
