"""Replay the signed two-address Msg payload on the static node #115 input."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


class SignedPairTests(unittest.TestCase):
    def test_pair(self):
        root = Path(__file__).resolve().parents[1]
        packet = root/'research/work-items/RE-005-node115-serialization-signed-pair'
        result = subprocess.run([sys.executable, '-B', packet/'rebuild.py', '--controls'],
                                cwd=root, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout.splitlines()[1:], (packet/'offline.log').read_text().splitlines()[1:])
        rec = json.loads((packet/'records.json').read_bytes())
        row, = rec['rows']
        self.assertEqual((row['start'], row['raw_equal_bytes'], row['equal_non_relocation_bytes']),
                         ('0x2706fa0', 1071, 1066))
        self.assertEqual([r['offset'] for r in row['relocations']], [29, 203, 330, 571, 608])
        self.assertEqual(rec['target_paths']['second']['calls'], ['sig', 'first', 'second'])
        self.assertEqual(rec['unwind']['cfa_bytes'], 59)
        self.assertIn('1086 bit flips', result.stdout)
