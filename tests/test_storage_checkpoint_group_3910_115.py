"""RE-009-i3910-storage-checkpoint-group: recorded references of one linked build, read back from node #115."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-checkpoint-group'


class StorageCheckpointGroup(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        self.assertGreater(len(rows), 20)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'node #115 binary required')
    def test_references(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('every reference equal in 15 windows, 6426 B (3 damaged records refused)', run.stdout)


if __name__ == '__main__':
    unittest.main()
