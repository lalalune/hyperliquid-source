"""Check the rebuilt destructors of a row vector followed by an L1Map against node 115 and the registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT/'research/work-items/RE-001-node115-p08-l1map-drops'
OPS = ROOT/'research/work-items/RE-001-node115-alt-l1map-ops'


class L1MapRowDrops(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_bodies_still_equal_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes'], totals['relocation_fields']), (5, 3300, 70))

    def test_shard_matches_records(self):
        self.run_script('register.py')

    def test_disjoint_from_ops_packet(self):
        mine = {r['start'] for r in json.loads((ITEM/'records.json').read_text())['records']}
        ops = {r['start'] for r in json.loads((OPS/'records.json').read_text())['records']}
        self.assertEqual(mine, {0x51b2f70, 0x5622a70, 0x5625690, 0x59487f0, 0x5946950})
        self.assertFalse(mine & ops)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-p08-l1map-drops/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/l1map_operations_p08drops.rs'])
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
