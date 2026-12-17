import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-001-i3929-raw-equal-basis'


class RawEqualBasis(unittest.TestCase):
    def test_recorded_snapshot_is_consistent(self):
        doc = json.loads((HERE / 'basis.json').read_text())
        self.assertFalse(doc['captured_binary_executed'])
        for group in doc['groups'].values():
            total = group['total']
            for key, value in total.items():
                self.assertEqual(value, sum(c.get(key, 0) for k, c in group.items() if k != 'total'), key)
            self.assertLessEqual(total['compiler bytes'], total['raw equal before placement'])
            self.assertLess(total['raw equal before placement'], total['raw equal bytes'])
        for key, value in doc['groups']['all']['total'].items():
            self.assertEqual(value, doc['groups']['first-party']['total'][key] + doc['groups']['dependency']['total'][key])
        readme = (HERE / 'README.md').read_text()
        for group in doc['groups'].values():
            for value in group['total'].values():
                if value != group['total']['relocation field bytes']:
                    self.assertIn(f'{value:,}', readme)
        for reuse in doc['shared_compiled_bodies'].values():
            for key in ('windows with other destinations', 'other-destination bytes',
                        'windows reaching code of another length', 'other-length bytes',
                        'windows reading another constant', 'other-constant bytes'):
                self.assertIn(f'{reuse[key]:,}', readme)

    def test_live_registry_replays(self):
        if not (ROOT / 'work/index/node-115-fde.tsv').is_file():
            subprocess.run([sys.executable, 'tools/fde_extents.py', '--release', '115'], cwd=ROOT, check=True, capture_output=True)
        proc = subprocess.run([sys.executable, '-B', str(HERE / 'basis.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('flipped-byte controls rejected 500', proc.stdout)
        self.assertNotIn('archive not replayable', proc.stdout)
        now, before = re.search(r'raw-equal now ([\d.]+), raw-equal before placement ([\d.]+)', proc.stdout).groups()
        self.assertLess(float(before), float(now))


if __name__ == '__main__':
    unittest.main()
