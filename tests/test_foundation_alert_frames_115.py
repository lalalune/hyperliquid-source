"""RE-002 #11364. Compare the alert build configurations to the #115 ELF."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

P = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-sweep-foundation-alerts'
R = runpy.run_path(str(P / 'replay.py'))


class AlertFrames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = R['uc'].load_target()
        cls.rows = json.loads((P / 'records.json').read_bytes())['records']

    def test_extents_and_ledger(self):
        self.assertEqual(R['check'](self.rows, self.image), (P / 'results.tsv').read_text())
        self.assertEqual(sum(R['PLAN'].values()), 11007)
        self.assertEqual(sum(r['frame']['lsda'] is not None for r in self.rows), 4)
        self.assertEqual(sum(k == 22 for row in self.rows for _, k in row['relocations']), 6)
        for bad in (self.rows[:-1], self.rows[::-1]):
            with self.assertRaises(ValueError):
                R['check'](bad, self.image)

    def test_build_and_relocation_substitution(self):
        bad = deepcopy(self.rows)
        bad[1]['packet'] = bad[2]['packet']
        with self.assertRaisesRegex(ValueError, 'build or symbol'):
            R['check'](bad, self.image)
        bad = deepcopy(self.rows)
        field = next(f for r in bad for f in r['relocations'] if f[1] == 4)
        field[1] = 2
        with self.assertRaisesRegex(ValueError, 'RELA sites'):
            R['check'](bad, self.image)

    def test_fresh_digest_does_not_hide_wrong_frame(self):
        for i in range(5):
            bad = deepcopy(self.rows)
            row = bad[i]
            row['frame']['cfa'] += '00000000'
            row['record'] = R['shared']['ledger'].frame_digest(R['shared']['decode'](row['frame']))
            with self.assertRaisesRegex(ValueError, 'frame differs'):
                R['check'](bad, self.image)
