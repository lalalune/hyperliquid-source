"""Rebuild the complete signed heartbeat with the node #115 static input."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


class SignedHeartbeatTests(unittest.TestCase):
    def test_heartbeat(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / 'research/work-items/RE-005-node115-serialization-signed-heartbeat'
        result = subprocess.run([sys.executable, '-B', packet/'rebuild.py', '--controls'],
                                cwd=root, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout.splitlines()[1:], (packet/'offline.log').read_text().splitlines()[1:])
        rec = json.loads((packet/'records.json').read_bytes())
        row, = rec['rows']
        self.assertEqual((row['start'], row['raw_equal_bytes'], row['equal_non_relocation_bytes']),
                         ('0x2706b60', 1051, 1045))
        self.assertEqual([r['offset'] for r in row['relocations']], [29, 181, 255, 294, 403, 442, 477])
        paths = rec['target_paths']
        self.assertEqual(paths['over']['calls'], ['sig', 'address', 'round', 'code'])
        self.assertEqual(paths['overflow']['budget'], ['mode', 'overflow'])
        self.assertEqual(paths['within']['budget'], ['mode', 'overflow', 'limit'])
        self.assertEqual(rec['unwind']['cfa_bytes'], 63)
        self.assertIn('four-byte charge rejected at [330, 340]', result.stdout)
