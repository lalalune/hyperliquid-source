"""Offline checks of RE-006-node115-transport-4of4-dec24-scope-reconciliation."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-scope-reconciliation'


class ScopeReconciliation(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_every_function_has_a_reason(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'reconcile.py'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('counted 245; every extent is a complete FDE', run.stdout)

    def test_inventory_registry_ledger_and_progress_agree(self):
        table = list(csv.DictReader((PACKET / 'reconcile.tsv').open(), delimiter='\t'))
        counted = {r['start'] for r in table if r['counted'] == 'yes'}
        ledger = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-identity-ledger/ledger.tsv'
        self.assertEqual(counted, {r['start'] for r in table if r['registry_owner'] == 'transport'})
        self.assertEqual(counted, {r['start'] for r in csv.DictReader(ledger.open(), delimiter='\t')})
        progress = json.loads((ROOT / 'research/progress.json').read_text())['components']['transport']
        self.assertEqual(progress['total_function_windows'], len(counted))


if __name__ == '__main__':
    unittest.main()
