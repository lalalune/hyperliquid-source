"""Offline replay of the #115 margin-table leverage comparison loops."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-alt-margin-table-compare'
spec = importlib.util.spec_from_file_location('alt_margin_table_compare', PACKET / 'rebuild.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class MarginTableCompare(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = packet.NODE.read_bytes()
        cls.stored = json.loads((PACKET / 'comparison.json').read_text())
        cls.built = packet.replay()

    def rejects(self, i, body=None, fields=None, message=''):
        built = list(self.built)
        built[i] = (body or built[i][0], built[i][1] if fields is None else fields)
        with self.assertRaisesRegex(ValueError, message):
            packet.measure(built, self.image)

    def test_replay_matches_stored_comparison(self):
        self.assertEqual(packet.measure(self.built, self.image), self.stored)
        self.assertEqual([r['end'] - r['start'] for r in self.stored['records']], [481, 481])

    def test_mutations_are_rejected(self):
        for i, (body, fields) in enumerate(self.built):
            masked = {f['offset'] + k for f in fields for k in range(4)}
            for at in [k for k in range(len(body)) if k not in masked][::37]:
                self.rejects(i, body[:at] + bytes([body[at] ^ 1]) + body[at + 1:])
            self.rejects(i, body[:-1])
            self.rejects(i, fields=fields[:-1])

    def test_searches_are_not_interchangeable(self):
        with self.assertRaises(ValueError):
            packet.measure(self.built[::-1], self.image)
        a, b = (body for body, _ in self.built)
        differing = [k for k in range(481) if a[k] != b[k]]
        self.assertEqual(differing, [packet.SEARCH + 1])

    def test_registered_windows(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-risk.json').read_text())
        mine = [w.get('prior_candidate', w) for w in shard['windows'] if w.get('prior_candidate', w)['source']['path'].startswith(packet.REL + '/')]
        self.assertEqual(mine, [packet.window(r) for r in self.stored['records']])


if __name__ == '__main__':
    unittest.main()
