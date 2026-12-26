"""RE-009-i3910-storage-closing-table: nothing is open for storage that the packet does not list."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-closing-table'


class StorageClosingTable(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        self.assertEqual({name for _, name in rows}, {'README.md', 'offline.log', 'open.json', 'table.json', 'verify.py'})
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'node #115 binary required')
    def test_open_items(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('PASS open now:', run.stdout)


if __name__ == '__main__':
    unittest.main()
