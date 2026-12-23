"""Owners of four large revm/h2 leads of node 115 reproduce from the ELF (Refs 11389)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-revm-h2-lead-owners'


class RevmH2LeadOwners115Test(unittest.TestCase):
    def test_owners_reproduce(self):
        done = subprocess.run([sys.executable, '-B', str(PACKET / 'owners.py'), '--check'],
                              capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr + done.stdout)
        rows = {r['start']: r for r in json.loads((PACKET / 'owners.json').read_text())}
        self.assertIn('revm-inspector', rows['0x433e7a0']['crates'])
        self.assertNotIn('revm-inspector', rows['0x4345480']['crates'])
        self.assertEqual(rows['0x151d0f0']['crates'], ['h2'])
        self.assertIn('hyper', rows['0x2a66330']['crates'])
        self.assertEqual(len(rows['0x4345480']['direct_callers']), 8)


if __name__ == '__main__':
    unittest.main()
