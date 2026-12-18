"""Check that Msg's two actual signed callees qualify in its own compilation."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


class JointMsgTests(unittest.TestCase):
    def test_direct_edges(self):
        root = Path(__file__).resolve().parents[1]
        p = root / 'research/work-items/RE-005-node115-serialization-msg-joint'
        result = subprocess.run([sys.executable, '-B', p/'rebuild.py'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout, (p/'offline.log').read_text())
        dispatch, heartbeat, pair = json.loads((p/'records.json').read_bytes())['rows']
        for edge, child, offset in zip(dispatch['relocations'][14:16], (heartbeat, pair),
                                       (1074, 1144), strict=True):
            self.assertEqual(edge['offset'], offset)
            self.assertEqual(edge['destination'], child['start'])
            self.assertEqual(edge['symbol'].removeprefix('.text.'), child['symbol'])
        self.assertEqual(sum(r['raw_equal_bytes'] for r in (dispatch, heartbeat, pair)), 5196)
        self.assertIn('exchanged payload symbols rejected', result.stdout)
