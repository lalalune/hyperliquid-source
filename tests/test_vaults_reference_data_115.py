"""Data objects that vaults functions of node #115 reach."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-vaults-reference-data'


class ReferenceData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'data.py')], cwd=ROOT, capture_output=True, text=True)
        cls.code, cls.out, cls.err = run.returncode, run.stdout, run.stderr

    def test_passes_with_controls(self):
        self.assertEqual(self.code, 0, self.err[-2000:])
        self.assertIn('CONTROLS PASS', self.out)
        self.assertEqual(self.out.count(': rejected'), 6)

    def test_counts(self):
        rows = json.loads((PACKET / 'records.json').read_text())['objects']
        self.assertEqual((len(rows), sum(r['size'] for r in rows)), (2, 34))


if __name__ == '__main__':
    unittest.main()
