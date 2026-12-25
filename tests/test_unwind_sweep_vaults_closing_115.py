"""Unwind records of the last 7 vaults functions of node #115."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-vaults-closing'


class UnwindClosing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        cls.code, cls.out, cls.err = run.returncode, run.stdout, run.stderr

    def test_passes_with_controls(self):
        self.assertEqual(self.code, 0, self.err[-2000:])
        self.assertIn('CONTROLS PASS', self.out)
        self.assertEqual(self.out.count(': rejected'), 8)

    def test_all_are_equal(self):
        rows = [r.split('\t') for r in (PACKET / 'results.tsv').read_text().splitlines()[1:]]
        self.assertEqual(len(rows), 7)
        self.assertEqual({r[3] for r in rows}, {'equal'})


if __name__ == '__main__':
    unittest.main()
