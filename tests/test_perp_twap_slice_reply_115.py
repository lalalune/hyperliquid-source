import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-perp-twap-slice-reply'
SHARD = ROOT / 'research/byte-windows/seven-dex-registry-01-1226.json'


class PerpTwapSliceReply(unittest.TestCase):
    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 is not available')
    def test_bodies_match_and_corruption_is_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count(' 0 differences outside '), 2)
        self.assertGreaterEqual(run.stdout.count('rejected: '), 6)

    def test_shard_lists_the_recorded_functions(self):
        windows = {w['start']: w for w in json.loads(SHARD.read_text())['windows']}
        for r in json.loads((PACKET / 'records.json').read_text())['records']:
            window = windows[r['start']]
            self.assertEqual((window['component'], window['end'], window['target_body_sha256']), ('orderbook', r['end'], r['target_body_sha256']))


if __name__ == '__main__':
    unittest.main()
