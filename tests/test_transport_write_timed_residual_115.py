import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-i11360-write-timed-residual'
SPEC = importlib.util.spec_from_file_location('write_timed_residual', PACKET / 'replay.py')
residual = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(residual)


class WriteTimedResidual115Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report, cls.candidate, cls.matched = residual.retained()
        cls.image = residual.wp.target_image()

    def check(self, report=None, candidate=None, matched=None):
        return residual.validate(
            self.report if report is None else report,
            self.candidate if candidate is None else candidate,
            self.matched if matched is None else matched,
            self.image)

    def mutate(self):
        return copy.deepcopy(self.report)

    def test_retained_packet_and_matched_native_placement(self):
        stats = self.check()
        self.assertEqual(stats, dict(raw_equal=4277, fields=118, relaxed_tls=2,
                                     referents=67, masked_bytes=478))
        summary = self.report['summary']
        self.assertEqual((summary['candidate_instructions'], summary['matched_instructions']), (938, 914))
        self.assertEqual((summary['candidate_basic_blocks'], summary['matched_basic_blocks']), (139, 129))
        self.assertEqual((summary['candidate_cfg_edges'], summary['matched_cfg_edges']), (152, 141))
        self.assertEqual((summary['candidate_lsda_rows'], summary['matched_lsda_rows']), (51, 47))
        self.assertEqual(summary['different_compared_positions'], 3631)
        self.assertEqual(summary['compared_positions'], 3864)
        self.assertEqual(summary['same_offset_block_extents'], 0)
        self.assertEqual(summary['lsda_multiset_intersection'], 0)

    def test_candidate_body_corruption_rejected(self):
        bad = bytearray(self.candidate)
        bad[0] ^= 1
        with self.assertRaises(ValueError):
            self.check(candidate=bytes(bad))

    def test_matched_body_corruption_rejected(self):
        bad = bytearray(self.matched)
        bad[0] ^= 1
        with self.assertRaises(ValueError):
            self.check(matched=bytes(bad))

    def test_cfg_edge_tampering_rejected(self):
        bad = self.mutate()
        block = next(row for row in bad['candidate']['blocks'] if row['successors'])
        block['successors'].pop()
        with self.assertRaises(ValueError):
            self.check(bad)

    def test_relocation_and_unwind_call_tampering_rejected(self):
        bad = self.mutate()
        bad['candidate']['relocated_calls'][0]['field_offset'] += 1
        with self.assertRaises(ValueError):
            self.check(bad)

    def test_lsda_tampering_rejected(self):
        bad = self.mutate()
        bad['candidate']['lsda_rows'][0][2] = '0x0'
        with self.assertRaises(ValueError):
            self.check(bad)

    def test_alignment_and_metric_inflation_rejected(self):
        bad = self.mutate()
        bad['summary']['different_compared_positions'] += 1
        with self.assertRaises(ValueError):
            self.check(bad)
        bad = self.mutate()
        bad['mnemonic_alignment'].pop()
        with self.assertRaises(ValueError):
            self.check(bad)

    def test_mismatch_segment_tampering_rejected(self):
        bad = self.mutate()
        segment = next(row for row in bad['comparison']['segments'] if row['kind'] == 'different')
        segment['kind'] = 'equal'
        with self.assertRaises(ValueError):
            self.check(bad)

    def test_cleanup_unwind_classification(self):
        counts = {}
        for label in ('candidate', 'matched'):
            calls = [row for row in self.report[label]['relocated_calls'] if row['lsda_row'] is not None]
            counts[label] = (
                len(calls),
                sum('Option$LT$tokio..runtime..Timer$GT$' in row['symbol'] for row in calls),
                sum('Arc$LT$T$C$A$GT$9drop_slow' in row['symbol'] for row in calls))
        self.assertEqual(counts, dict(candidate=(10, 5, 3), matched=(5, 2, 1)))


if __name__ == '__main__':
    unittest.main()
