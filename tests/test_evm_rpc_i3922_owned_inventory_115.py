import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-011-i3922-evm-rpc-owned-inventory'


class OwnedInventory115Test(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {'README.md', 'inventory.py', 'inventory.tsv', 'offline.log'})
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_replay_matches_log(self):
        run = subprocess.run([sys.executable, '-B', str(PKT / 'inventory.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertEqual(run.stdout, (PKT / 'offline.log').read_text())

    def test_corrected_owners(self):
        rows = {}
        for shard in ('fp-evm-rpc', 'fp-foundation'):
            for w in json.loads((ROOT / f'research/byte-windows/{shard}.json').read_text())['windows']:
                rows[w['start']] = w
        for start in (0x14a81e0, 0x1537720, 0x15895e0, 0x17040a0, 0x1718b10, 0x1883da0, 0x1d9c750, 0x22ffec0):
            self.assertEqual(rows[start]['dependency_identity'], 'vendored-crates:serde_core')
        for start in (0x1e6e3c0, 0x1e74760, 0x1ec4460, 0x1f16510, 0x1f1ee60, 0x1f4cb80):
            self.assertEqual(rows[start]['component'], 'evm-rpc')
            self.assertNotIn('dependency', rows[start])


if __name__ == '__main__':
    unittest.main()
