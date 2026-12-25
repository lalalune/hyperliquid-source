"""Replay and controls for the node 115 timeout-check StackJob::execute comparisons (issue 11389)."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-p20-timeout-verify-execute'
SHARD = ROOT / 'research/byte-windows/dep-p20-timeout-verify-execute.json'


class TimeoutVerifyExecuteTests(unittest.TestCase):
    def run_verify(self, *args):
        return subprocess.run([sys.executable, str(PACKET / 'verify.py'), *args], capture_output=True, text=True, cwd=ROOT)

    def test_replay(self):
        r = self.run_verify()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('verified 3 functions 2588 bytes', r.stdout)

    def test_controls(self):
        r = self.run_verify('--controls')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('controls rejected: 21', r.stdout)

    def test_shard_matches_records(self):
        rec = json.loads((PACKET / 'records.json').read_text())
        windows = json.loads(SHARD.read_text())['windows']
        self.assertEqual(len(windows), len(rec['models']))
        for i, (w, m) in enumerate(zip(windows, rec['models'])):
            self.assertEqual(w['start'], int(m['address'], 16))
            self.assertEqual(w['end'] - w['start'], m['bytes'])
            self.assertEqual(w['source']['offset'], m['source_offset'])
            self.assertEqual(w['relocations']['pointer'], ['models', i, 'fields'])
            self.assertEqual(w['dependency'], 'vendored-crates')


if __name__ == '__main__':
    unittest.main()
