"""Closing audit of the 235 vaults functions of node #115."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3925-vaults-closing-audit'


class ClosingAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'audit.py')], cwd=ROOT, capture_output=True, text=True)
        cls.code, cls.out, cls.err = run.returncode, run.stdout, run.stderr

    def test_passes_with_controls(self):
        self.assertEqual(self.code, 0, self.err[-2000:])
        self.assertIn('AUDIT PASS', self.out)
        self.assertEqual(self.out.count(': rejected'), 10)
        # The mask controls start from masks that are accepted, also when no live window has one.
        self.assertRegex(self.out, r'CONTROL masks of the (live|replaced) row \S+ at 0x[0-9a-f]+: [1-9]\d* fields accepted unchanged')
        self.assertIn('a mask removed: rejected (0x', self.out)
        self.assertIn('bytes differ outside the masks', self.out)

    def test_summary(self):
        s = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual((s['functions']['count'], s['functions']['bytes']), (235, 355038))
        self.assertEqual(s['unwind']['verdicts'], {'equal': 235})
        for name in ('.rodata', '.data.rel.ro', '.data'):
            self.assertEqual(s['references'][name]['distinct'], s['references'][name]['compared'], name)

    def test_the_open_callees_are_the_ones_the_readme_names(self):
        rows = [r.split('\t') for r in (PACKET / 'references.tsv').read_text().splitlines()[1:]]
        open_ = {r[1] for r in rows if r[0] in ('function', 'got-function') and not r[6]}
        self.assertEqual(open_, {'0x4e386d0', '0x5490660', '0x55a03c0', '0x57cbe30', '0x421b2e0'})
        text = (PACKET / 'README.md').read_text()
        self.assertTrue(all(f'`{a}`' in text for a in open_))


if __name__ == '__main__':
    unittest.main()
