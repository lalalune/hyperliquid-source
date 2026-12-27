import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-011-i3918-evm-owned-inventory'


class EvmOwnedInventory115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-owned-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'inventory.py', 'inventory.tsv', 'offline.log', 'registry.log', 'roots.tsv'])
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)

    def test_inventory_counts(self):
        rows = [l.split('\t') for l in (PKT / 'inventory.tsv').read_text().splitlines()[1:]]
        self.assertEqual(len(rows), 4529)
        self.assertEqual(sum(int(r[2]) for r in rows), 2745070)
        roots = {int(l.split('\t')[0], 16) for l in (PKT / 'roots.tsv').read_text().splitlines()[1:]}
        self.assertEqual(len(roots), 314)
        kinds = {int(r[0], 16): r[3] for r in rows}
        self.assertTrue(all(kinds[f] in ('proved-owner', 'evm-source') for f in roots))

    def test_replay_matches_log(self):
        run = subprocess.run([sys.executable, '-B', str(PKT / 'inventory.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True)
        self.assertEqual(run.stdout, (PKT / 'offline.log').read_text())


if __name__ == '__main__':
    unittest.main()
