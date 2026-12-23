import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-abci-tokio-poll-read-thunks'


class TokioPollReadThunks(unittest.TestCase):
    def test_census_and_registration(self):
        if not (ROOT / 'artifacts/node/115/hl-node').exists():
            self.skipTest('node #115 artifact not fetched')
        out = subprocess.run([sys.executable, 'census.py'], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('VERIFIED: 4 tokio raw::poll/try_read_output thunk windows, 20 B, 4 raw-equal B', out.stdout)
        out = subprocess.run([sys.executable, 'register.py'], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('4 windows 20 bytes', out.stdout)


if __name__ == '__main__':
    unittest.main()
