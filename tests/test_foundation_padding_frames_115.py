"""RE-002 #11364, RE-001 #3906. Recheck all six prior padding cases against #115."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-foundation-padding'
PROBE = runpy.run_path(str(PACKET / 'replay.py'))
SHARED = PROBE['shared']


class FoundationPaddingFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = PROBE['uc'].load_target()
        doc = json.loads((PACKET / 'records.json').read_bytes())
        if doc['target_sha256'] != PROBE['uc'].SHA256:
            raise ValueError('wrong target')
        cls.rows = doc['records']

    def test_complete_prior_set(self):
        self.assertEqual(PROBE['check'](self.rows, self.target), (PACKET / 'results.tsv').read_text())
        self.assertEqual(len(self.rows), 28)
        self.assertEqual(sum(PROBE['TARGETS'].values()), 15599)
        self.assertEqual(len({row['symbol'] for row in self.rows if row['start'] in PROBE['PADDING']}), 4)
        self.assertTrue(all(row['frame']['lsda'] for row in self.rows))
        with self.assertRaisesRegex(ValueError, 'missing'):
            PROBE['check'](self.rows[1:], self.target)
        bad = deepcopy(self.rows)
        bad[0]['packet'] = bad[-1]['packet']
        with self.assertRaisesRegex(ValueError, 'wrong source'):
            PROBE['check'](bad, self.target)

    def test_ambiguous_instruction_match(self):
        rows = deepcopy(self.rows)
        by_start = {row['start']: row for row in rows}
        first, second = by_start[0x2D9EBD0], by_start[0x2D9FC50]
        self.assertEqual(first['body'], second['body'])
        self.assertNotEqual(first['symbol'], second['symbol'])
        first['symbol'] = second['symbol']
        with self.assertRaisesRegex(ValueError, 'wrong source model'):
            PROBE['check'](rows, self.target)

    def test_padding_is_significant(self):
        for original in self.rows:
            start = original['start']
            for delta in (-4, 4):
                with self.subTest(start=hex(start), delta=delta):
                    row = deepcopy(original)
                    frame = row['frame']
                    cfa = bytes.fromhex(frame['cfa'])
                    frame['cfa'] = (cfa[:-4] if delta < 0 else cfa + bytes(4)).hex()
                    row['record'] = SHARED['ledger'].frame_digest(SHARED['decode'](frame))
                    with self.assertRaisesRegex(ValueError, 'frame differs'):
                        SHARED['check']([row], self.target, {start: PROBE['TARGETS'][start]})

    def test_code_extent_and_relocation(self):
        for row in self.rows:
            start = row['start']
            with self.subTest(start=hex(start)):
                code = bytearray.fromhex(row['body'])
                code[0] ^= 1
                for bad in (dict(row, body=code.hex()), dict(row, body=row['body'][:-2]),
                            dict(row, relocations=[[0, 0]] + row['relocations'])):
                    with self.assertRaises(ValueError):
                        SHARED['check']([bad], self.target, {start: PROBE['TARGETS'][start]})
