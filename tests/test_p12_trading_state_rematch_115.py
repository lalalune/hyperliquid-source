"""Offline replay of the #115 trading-state serializers of part list p12, rebuilt from the committed harness."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3929-p12-trading-state-rematch'
spec = importlib.util.spec_from_file_location('p12_trading_state_rematch', PACKET / 'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
ts, base = packet.ts, packet.base


class TradingStateRematch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        packet.mine()
        cls.image = base.Image(base.NODE.read_bytes())
        cls.records = json.loads((PACKET / 'comparison.json').read_text())['records']
        cls.data = (PACKET / 'bodies.bin').read_bytes()
        cls.windows = json.loads((ROOT / ts.SHARD).read_text())['windows']

    def test_records_replay_and_controls(self):
        total = ts.measure(self.image, self.records, self.data)
        self.assertEqual(total['functions'], len(self.records))
        self.assertIn(json.dumps(total), (PACKET / 'offline.log').read_text())
        self.assertTrue(all(ts.controls(self.image, self.records, self.data).values()))

    def test_every_record_is_on_the_part_list(self):
        for r in self.records:
            self.assertEqual(ts.SCOPE.get(r['start']), r['end'])

    def test_windows_are_the_records(self):
        self.assertEqual(sorted((w['start'], w['end']) for w in self.windows),
                         sorted((r['start'], r['end']) for r in self.records))
        self.assertTrue(all(w['source']['path'] == packet.REL + '/bodies.bin' for w in self.windows))

    def test_other_record_is_rejected(self):
        r = copy.deepcopy(next(r for r in self.records if r['basis'] == 'literals'))
        other = next(s for s, e in self.image.ends.items() if e - s == r['end'] - r['start'] and s != r['start'])
        r['start'], r['end'] = other, other + r['end'] - r['start']
        with self.assertRaises((ValueError, SystemExit, AssertionError)):
            ts.measure(self.image, [r], self.data)


if __name__ == '__main__':
    unittest.main()
