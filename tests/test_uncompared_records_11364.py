"""RE-002 #11364: the list of uncompared #115 unwind records rederives from the node and the catalogue."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / 'research' / 'work-items' / 'RE-002-i11364-uncompared-records'


class UncomparedRecords115Test(unittest.TestCase):
    def test_verify(self):
        proc = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('"short window is partial": true', proc.stdout)
        self.assertNotIn('false', proc.stdout.split('controls:')[1])

    def test_summary(self):
        doc = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        groups = doc['groups']
        self.assertEqual(groups['all']['functions'], 135313)
        self.assertEqual(groups['all']['fde_bytes'], 7803680)
        self.assertEqual(groups['compared']['functions'] + groups['uncompared']['functions'], 135313)
        rows = (PACKET / 'uncompared.tsv').read_text().splitlines()[1:]
        self.assertEqual(len(rows), groups['uncompared']['functions'])
        self.assertEqual(sum(int(r.split('\t')[2]) for r in rows), groups['uncompared']['fde_bytes'])


if __name__ == '__main__':
    unittest.main()
