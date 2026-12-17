"""RE-004 node #115 fee credit bodies 0x3c1a250/0x3c1a3f0/0x3c18260/0x3c18260: relocation-qualified identity replay."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-fee-credit-identity'


class FeeCreditIdentity115Tests(unittest.TestCase):
    def test_verify_replay(self):
        p = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT,
                           capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr or p.stdout)
        self.assertIn('non-relocation equal 359/359', p.stdout)
        self.assertIn('non-relocation equal 255/255', p.stdout)
        self.assertIn('non-relocation equal 281/281', p.stdout)
        self.assertIn('swapped bodies rejected', p.stdout)

    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_ledger_windows(self):
        sys.path.insert(0, str(ROOT / 'tools'))
        from byte_progress import load_registry
        ledger = load_registry(ROOT)
        spans = {(w['start'], w['end']) for w in ledger['windows'] if w['component'] == 'fees'}
        self.assertIn((0x3c1a250, 0x3c1a3eb), spans)
        self.assertIn((0x3c1a3f0, 0x3c1a50b), spans)
        self.assertIn((0x3c18260, 0x3c18389), spans)


if __name__ == '__main__':
    unittest.main()
