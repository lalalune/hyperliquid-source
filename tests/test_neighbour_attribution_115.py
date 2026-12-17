"""Node #115 neighbour attribution: recorded scores match the ledger, the reviews and the target."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / 'research/work-items/RE-001-node115-neighbour-attribution-test'


class NeighbourAttribution115Test(unittest.TestCase):
    def test_scores_and_negative_controls(self):
        done = subprocess.run([sys.executable, str(PACKET / 'score.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / 'offline.log').read_text().split('\n', 1)[1])


if __name__ == '__main__':
    unittest.main()
