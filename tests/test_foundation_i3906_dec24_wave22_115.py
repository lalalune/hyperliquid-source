import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3906-foundation-dec24-wave22'
SHARD = ROOT / 'research/byte-windows/fp-foundation-3906-dec24-wave22.json'


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 is not available')
class Wave22(unittest.TestCase):
    def test_bodies_match_and_corruption_is_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count(' 0 differences outside '), 2)
        self.assertGreaterEqual(run.stdout.count('rejected: '), 6)

    def test_shard_lists_exactly_the_recorded_functions(self):
        records = json.loads((PACKET / 'records.json').read_text())['records']
        windows = json.loads(SHARD.read_text())['windows']
        self.assertEqual([(w['start'], w['end'], w['target_body_sha256']) for w in windows],
                         [(r['start'], r['end'], r['target_body_sha256']) for r in records])

    def test_the_crate_function_is_not_credited_as_first_party(self):
        owners = {w['start']: w.get('dependency') for w in json.loads(SHARD.read_text())['windows']}
        self.assertEqual(owners, {0x15ed290: None, 0x14e5330: 'vendored-crates'})


if __name__ == '__main__':
    unittest.main()
