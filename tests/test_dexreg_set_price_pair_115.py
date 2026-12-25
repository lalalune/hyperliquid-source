"""Committed evidence check for RE-007-node115-dex-registry-set-price-pair (issue #3920)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-node115-dex-registry-set-price-pair'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


# Vec collect copies registered first, from source, by RE-007-i3920-dex-pair-target-collect.
ALREADY = {0x234d370: 'node115-i3920-pairset-234d370', 0x5b97860: 'node115-i3920-pairset-5b97860'}


class Packet(unittest.TestCase):
    def test_committed_bodies(self):
        run = subprocess.run([sys.executable, 'verify.py'], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('PASS 5 windows, 3525 B', run.stdout)

    def test_registered_once(self):
        windows = [w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115']
        for rec in json.loads((PACKET / 'records.json').read_text())['records']:
            hits = [w for w in windows if w['start'] < rec['end'] and w['end'] > rec['start']]
            self.assertEqual([(w['id'], w['start'], w['end']) for w in hits], [(ALREADY.get(rec['start'], rec['id']), rec['start'], rec['end'])])


if __name__ == '__main__':
    unittest.main()
