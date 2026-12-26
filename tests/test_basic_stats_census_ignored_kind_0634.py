"""Census counts: an absent kind means zero, not unchecked (RE-001-basic-stats-factory-115)."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-basic-stats-factory-115'
spec = importlib.util.spec_from_file_location('basic_stats_verify_0634', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class CensusIgnoredKind(unittest.TestCase):
    def test_deleted_nonzero_kind_and_extra_target_rejected(self):
        rows = {'0x5d35070': {'call': 654, 'tail jump': 36, 'lea': 0}}
        # As committed: jumps listed, leas absent (= 0).
        self.assertIsNone(packet.census_mismatch(
            rows, {'0x5d35070': {'calls': 654, 'jumps': 36}}))
        # Deleting the nonzero jumps entry used to skip the check entirely.
        self.assertIsNotNone(packet.census_mismatch(
            rows, {'0x5d35070': {'calls': 654}}))
        # A target present in callers.tsv but absent from counts was ignored.
        self.assertIsNotNone(packet.census_mismatch(
            {**rows, '0x999': {'call': 1, 'tail jump': 0, 'lea': 0}},
            {'0x5d35070': {'calls': 654, 'jumps': 36}}))


if __name__ == '__main__':
    unittest.main()
