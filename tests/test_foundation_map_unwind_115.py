"""RE-002 #11364 and #3906. Match FDE sizes and reject forged compiled records."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-foundation-maps'
replay = runpy.run_path(str(PACKET / 'replay.py'))


class MapUnwind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((PACKET / 'records.json').read_bytes())['records']
        cls.target = replay['uc'].load_target()
        cls.wanted = replay['snapshot']()

    def check(self, rows):
        return replay['check'](rows, self.target, self.wanted)

    def test_ledger(self):
        self.assertEqual(self.check(self.rows), (PACKET / 'results.tsv').read_text())
        self.assertEqual(sum(r['result'] == 'equal' for r in self.rows), 99)
        self.assertEqual([r['start'] for r in self.rows if r['result'] == 'padding'],
                         [0x2a8d450, 0x4e39300])
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.check(self.rows[1:])

    def test_corrupt_frames_even_with_recomputed_digest(self):
        for field in ('cie', 'cfa', 'lsda'):
            rows = deepcopy(self.rows)
            row = next(r for r in rows if r['start'] == 0x1596860)
            frame = row['frame']
            corrupt = bytearray.fromhex(frame[field])
            corrupt[-1] ^= 1
            frame[field] = corrupt.hex()
            row['record'] = replay['ledger'].frame_digest(replay['decode'](frame))
            with self.assertRaisesRegex(ValueError, 'unwind difference'):
                self.check(rows)

    def test_corrupt_body_and_extent(self):
        rows = deepcopy(self.rows)
        raw = bytearray.fromhex(rows[0]['body'])
        raw[0] ^= 1
        rows[0]['body'] = raw.hex()
        with self.assertRaisesRegex(ValueError, 'compiled code'):
            self.check(rows)
        rows[0]['body'] = raw[:-1].hex()
        with self.assertRaisesRegex(ValueError, 'extent'):
            self.check(rows)

    def test_tls_register(self):
        rows = deepcopy(self.rows)
        row = next(r for r in rows if any(t == 22 for _, t in r['relocations']))
        pos = next(p for p, t in row['relocations'] if t == 22)
        raw = bytearray.fromhex(row['body'])
        raw[pos-1] ^= 8
        row['body'] = raw.hex()
        with self.assertRaisesRegex(ValueError, 'relaxation'):
            self.check(rows)
