"""Node #115 functions that name the type they decode: the recorded list matches the target."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / 'research/work-items/RE-001-node115-decoder-type-names'


class DecoderTypeNames115Test(unittest.TestCase):
    def test_list_and_negative_controls(self):
        done = subprocess.run([sys.executable, str(PACKET / 'decoders.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stdout, (PACKET / 'offline.log').read_text().split('\n', 1)[1])


if __name__ == '__main__':
    unittest.main()
