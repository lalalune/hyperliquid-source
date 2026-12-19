"""Checks for RE-010-node115-action-dispatch-unwind-ledger."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research' / 'work-items' / 'RE-010-node115-action-dispatch-unwind-ledger'


class ActionDispatchUnwindLedgerTest(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_fresh_derivation(self):
        out = subprocess.run([sys.executable, str(PACKET / 'ledger.py')], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('ledger.py: OK', out.stdout)

    def test_summary(self):
        s = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual((s['windows'], s['bytes']), (733, 696755))
        self.assertEqual(s['by_status']['equal'], [478, 565457])
        self.assertEqual(s['by_status']['padding'], [24, 18089])
        self.assertEqual(s['by_status']['open'], [228, 103584])
        self.assertEqual(s['by_status']['call-site-ranges'][0] + s['by_status']['cfa-and-table'][0], 3)


if __name__ == '__main__':
    unittest.main()
