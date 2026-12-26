"""Check the rebuilt clone of a value with two wrapped maps against node 115 and the registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT/'research/work-items/RE-001-node115-p08-l1map-wrapped-maps-clone'


class WrappedMapsClone(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_bodies_still_equal_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes']), (2, 790))

    def test_shard_matches_records(self):
        self.run_script('register.py')

    def test_operands(self):
        report = json.loads((ITEM/'records.json').read_text())
        self.assertEqual([(r['start'], r['end']) for r in report['records']], [(0x5208e20, 0x5208f6c), (0x561a000, 0x561a1ca)])
        for record in report['records']:
            calls = [o.get('destination') for o in record['operands']]
            self.assertEqual(calls[:3], ['0x522f620', '0x5854330', '0x521b4d0'])

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (ITEM / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {'README.md', 'offline.log', 'records.json', 'bodies.bin', 'rebuild.py', 'register.py', 'controls.py', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'src/bin/l1map_copies_wrapped_maps.rs'})
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
