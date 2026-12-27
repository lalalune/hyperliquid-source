"""RE-002 #11364 and RE-001 #3906. Static Foundation unwind replay."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-foundation-readers'
REPLAY = runpy.run_path(str(PACKET / 'replay.py'))


class FoundationReaderFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = REPLAY['uc'].load_target()
        cls.plan = REPLAY['plan']()
        doc = json.loads((PACKET / 'records.json').read_bytes())
        if doc['target_sha256'] != REPLAY['uc'].SHA256:
            raise ValueError('wrong target')
        cls.rows = doc['records']

    def check(self, rows):
        return REPLAY['check'](rows, self.target, self.plan)

    def test_complete_ledger(self):
        self.assertEqual(self.check(self.rows), (PACKET / 'results.tsv').read_text())
        self.assertEqual(sum(self.plan.values()), 39392)
        self.assertEqual(sum(r['frame']['lsda'] is not None for r in self.rows), 36)
        with self.assertRaisesRegex(ValueError, 'missing'):
            self.check(self.rows[:-1])
        with self.assertRaisesRegex(ValueError, 'repeated'):
            self.check([self.rows[0]] + self.rows)

    def test_every_code_body_and_extent(self):
        for row in self.rows:
            with self.subTest(start=hex(row['start'])):
                plan = {row['start']: self.plan[row['start']]}
                code = bytearray.fromhex(row['body'])
                code[0] ^= 1
                with self.assertRaises(ValueError):
                    REPLAY['check']([dict(row, body=code.hex())], self.target, plan)
                with self.assertRaisesRegex(ValueError, 'extent'):
                    REPLAY['check']([dict(row, body=code[1:].hex())], self.target, plan)

    def test_frames_even_with_fresh_digest(self):
        for field in ('cie', 'cfa', 'lsda', 'range', 'personality', 'types'):
            with self.subTest(field=field):
                rows = deepcopy(self.rows)
                row = next(r for r in rows if r['frame']['lsda'] is not None)
                frame = row['frame']
                if field == 'range':
                    frame[field] += 1
                elif field == 'personality':
                    frame[field] = 'other_personality'
                elif field == 'types':
                    frame[field] = ['wrong_type']
                else:
                    data = bytearray.fromhex(frame[field])
                    data[-1] ^= 1
                    frame[field] = data.hex()
                row['record'] = REPLAY['ledger'].frame_digest(REPLAY['decode'](frame))
                with self.assertRaisesRegex(ValueError, 'frame differs'):
                    self.check(rows)

    def test_extra_cfa_padding_is_a_difference(self):
        for start in (0x2A8D450, 0x4E39300):
            row = deepcopy(next(r for r in self.rows if r['start'] == start))
            row['frame']['cfa'] += '00000000'
            row['record'] = REPLAY['ledger'].frame_digest(REPLAY['decode'](row['frame']))
            with self.assertRaisesRegex(ValueError, 'frame differs'):
                REPLAY['check']([row], self.target, {start: 136})

    def test_relocation_controls(self):
        rows = deepcopy(self.rows)
        row = next(r for r in rows if any(k == 22 for _, k in r['relocations']))
        at = next(i for i, k in row['relocations'] if k == 22)
        code = bytearray.fromhex(row['body'])
        code[at - 1] ^= 1
        with self.assertRaisesRegex(ValueError, 'invalid relaxation'):
            REPLAY['check']([dict(row, body=code.hex())], self.target,
                            {row['start']: self.plan[row['start']]})
        fields = row['relocations']
        fields.insert(0, fields[0])
        with self.assertRaisesRegex(ValueError, 'field bounds'):
            self.check(rows)
        fields[0] = [at, 1]
        with self.assertRaisesRegex(ValueError, 'relocation kind'):
            self.check(rows)
