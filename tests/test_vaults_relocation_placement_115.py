"""Masked relocation fields of vaults functions of node #115, filled and checked."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-vaults-relocation-placement'


class RelocationPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'place.py')], cwd=ROOT, capture_output=True, text=True)
        cls.code, cls.out, cls.err = run.returncode, run.stdout, run.stderr

    def test_passes_with_controls(self):
        self.assertEqual(self.code, 0, self.err[-2000:])
        self.assertIn('PLACE PASS', self.out)
        self.assertEqual(self.out.count(': rejected'), 1)

    def test_counts(self):
        rows = json.loads((PACKET / 'comparison.json').read_text())['rows']
        filled = [r for r in rows if r['placed']]
        self.assertEqual((len(rows), len(filled), sum(r['fields'] for r in filled), sum(r['bytes'] for r in filled)),
                         (43, 41, 1522, 82156))
        self.assertEqual({r['start'] for r in rows if not r['placed']}, {'0x3dda220', '0x5b064c0'})


if __name__ == '__main__':
    unittest.main()
