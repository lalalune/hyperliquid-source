"""Check the rebuilt VecDeque fold and try_fold helpers of two VecDeque copies against node 115 and the registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT/'research/work-items/RE-001-node115-p08-l1map-vec-try-folds'
RINGS = ROOT/'research/work-items/RE-001-node115-p08-l1map-ring-folds'
OPS = ROOT/'research/work-items/RE-001-node115-alt-l1map-ops'


class L1MapVecTryFolds(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_bodies_still_equal_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes']), (11, 5439))

    def test_shard_matches_records(self):
        self.run_script('register.py')

    def test_disjoint_from_ops_and_ring_packets(self):
        mine = {r['start'] for r in json.loads((ITEM/'records.json').read_text())['records']}
        ops = {r['start'] for r in json.loads((OPS/'records.json').read_text())['records']}
        rings = {r['start'] for r in json.loads((RINGS/'records.json').read_text())['records']}
        self.assertEqual(mine, {0x4fdf070, 0x4fe0900, 0x4fde630, 0x4fcf190, 0x4fdfc90, 0x4fd5f00, 0x4fe18f0, 0x4fdce00, 0x4fe0e50, 0x4fe0150, 0x4fd3a20})
        self.assertFalse(mine & (ops | rings))

    def test_manifest(self):
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
