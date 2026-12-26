"""Regression: fees data closure must pin data.bin layout and reloc slots."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-agy-fees-data-closure"
spec = importlib.util.spec_from_file_location("fees_data_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def fixture():
    return [
        {"id": "a", "address": 0x1000, "size": 16, "section": ".rodata",
         "data_offset": 0, "relocations": None},
        {"id": "b", "address": 0x2000, "size": 24, "section": ".data.rel.ro",
         "data_offset": 16, "relocations": [{"offset": 0}, {"offset": 8}, {"offset": 16}]},
    ]


class FeesDataLayoutTests(unittest.TestCase):
    def test_exact_layout_passes(self):
        verify.check_record_layout(fixture(), 40)

    def test_duplicate_reloc_and_shifted_offset_rejected(self):
        recs = fixture()
        recs[1]["relocations"].append({"offset": 0})  # inflated slot count
        with self.assertRaises(ValueError):
            verify.check_record_layout(recs, 40)
        recs = fixture()
        recs[1]["data_offset"] = 8  # overlapping slice
        with self.assertRaises(ValueError):
            verify.check_record_layout(recs, 40)
        recs = fixture()
        recs[0]["relocations"] = [{"offset": 0}]  # ignored by old else-branch
        with self.assertRaises(ValueError):
            verify.check_record_layout(recs, 40)


if __name__ == "__main__":
    unittest.main()
