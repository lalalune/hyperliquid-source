"""Unwind record of the vaults function 0x47fd9b0 of node #115."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-vaults-47fd9b0'


class Unwind47fd9b0(unittest.TestCase):
    def test_equal_with_controls(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr[-2000:])
        self.assertIn('CHECK PASS: 0x47fd9b0 equal, FDE 64 bytes, LSDA 0 bytes', run.stdout)
        self.assertEqual(run.stdout.count(': rejected'), 6)

    def test_record(self):
        rec = json.loads((PACKET / 'record.json').read_text())
        self.assertEqual((rec['compiled']['range'], len(rec['compiled']['cfa'])), (404, 96))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-unwind-vaults-47fd9b0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'offline.log', 'record.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ')
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
