"""RE-002 #11364: unwind verdicts of other-build windows recheck against node #115; negative controls rejected."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / 'research' / 'work-items' / 'RE-002-i11364-build-variants'


class BuildVariants115Test(unittest.TestCase):
    def test_static_verify(self):
        proc = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('4933 windows rechecked against #115', proc.stdout)
        self.assertEqual(proc.stdout.count(': rejected'), 14)
        self.assertNotIn('ACCEPTED', proc.stdout)

    def test_summary(self):
        doc = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(doc['totals']['open.equal']['windows'], 4904)
        self.assertEqual(doc['totals']['improved.equal']['windows'], 17)
        rows = [line.split('\t') for line in (PACKET / 'results.tsv').read_text().splitlines()[1:]]
        settled = sorted(r[0] for r in rows if r[2] == 'call-site-ranges')
        self.assertEqual(settled, ['3f1b650', '3f219a0', '3f25bd0'])

    def test_callsites(self):
        doc = json.loads((PACKET / 'callsites.json').read_text())
        self.assertEqual(sorted(doc), ['1826cd0', '18de720', '2fab5b0', '38907e0', '3f303b0', '47fea80'])
        self.assertTrue(all(w['same_behaviour'] for w in doc.values()))
        kinds = sorted(d['kind'] for w in doc.values() for d in w['rows'])
        self.assertEqual(kinds, ['leaf'] * 5 + ['sdallocx', 'tail jump'])


if __name__ == '__main__':
    unittest.main()
