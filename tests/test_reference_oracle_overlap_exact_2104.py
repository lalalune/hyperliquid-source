import importlib.util
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("test_reference_oracle_config_change_rmp_4208d00_115_2104", ROOT / "tests/test_reference_oracle_config_change_rmp_4208d00_115.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
START, END = 0x4208D00, 0x4209201


def win(wid, start=START, end=END, target="node115"):
    return {"id": wid, "start": start, "end": end, "target": target}


class OverlapExact(unittest.TestCase):
    def test_own_window_spared(self):
        self.assertEqual(m.other_overlapping_ids([win("own")], START, END), [])

    def test_duplicate_exact_extent_named(self):
        rows = [win("own"), win("duplicate")]
        self.assertEqual(m.other_overlapping_ids(rows, START, END), ["duplicate"])

    def test_partial_overlap_and_other_target(self):
        rows = [win("own"), win("partial", START + 1, END + 1),
                win("elsewhere", START, END, target="other")]
        self.assertEqual(m.other_overlapping_ids(rows, START, END), ["partial"])


if __name__ == "__main__":
    unittest.main()
