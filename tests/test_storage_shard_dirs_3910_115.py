"""RE-009-i3910-storage-shard-dirs: 0x23702c0 and its references."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-shard-dirs'


class StorageShardDirs(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines()]
        self.assertEqual(len(rows), 10)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'node #115 binary required')
    def test_records(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('PASS 0x23702c0: 273 B, 10 of 10 references equal', run.stdout)


if __name__ == '__main__':
    unittest.main()
