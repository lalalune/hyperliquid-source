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
        self.assertIn('2952 windows rechecked against #115', proc.stdout)
        self.assertEqual(proc.stdout.count(': rejected'), 5)

    def test_summary(self):
        doc = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(doc['totals']['open.equal']['windows'], 2940)
        self.assertEqual(doc['totals']['improved.equal']['windows'], 7)
        rows = [line.split('\t') for line in (PACKET / 'results.tsv').read_text().splitlines()[1:]]
        settled = sorted(r[0] for r in rows if r[2] == 'call-site-ranges')
        self.assertEqual(settled, ['3f1b650', '3f219a0', '3f25bd0'])


if __name__ == '__main__':
    unittest.main()
