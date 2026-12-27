"""Checks for RE-010-node115-action-dispatch-unwind-ledger."""
import csv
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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['../../../tests/test_action_dispatch_unwind_ledger_115.py', 'README.md', 'action-drop.sh', 'collect.py', 'fixed-work.sh', 'ledger.py', 'ledger.tsv', 'objects.tsv', 'offline.log', 'packets.txt', 'padding.py', 'pdi-refresh.sh', 'summary.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_fresh_derivation(self):
        out = subprocess.run([sys.executable, str(PACKET / 'ledger.py')], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('ledger.py: OK', out.stdout)

    def test_summary(self):
        s = json.loads((PACKET / 'summary.json').read_text())
        self.assertEqual((s['windows'], s['bytes']), (792, 745081))
        self.assertEqual(s['by_status'], {'equal': [744, 708504], 'open': [2, 1805], 'padding': [46, 34772]})
        self.assertEqual(s['open_by_reason'], {'no-record': [2, 1805]})

    def test_padding_is_compiled_side(self):
        out = subprocess.run([sys.executable, str(PACKET / 'padding.py')], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn('padding windows 46 bytes 34772 node-padded 0 compiled-padded 46', out.stdout)

    def test_router_counterexamples_and_new_measurements(self):
        with (PACKET / 'ledger.tsv').open() as fh:
            current = {r['start']: r for r in csv.DictReader(fh, delimiter='\t')}
        with (PACKET / 'objects.tsv').open() as fh:
            prior = {r['start']: r for r in csv.DictReader(fh, delimiter='\t')}
        for start in ('0x54a2f90', '0x54a3a00', '0x55faa80'):
            with self.subTest(start=start):
                mismatch = 'call-site-ranges' if start == '0x55faa80' else 'cfa-and-table'
                self.assertEqual(prior[start]['result'], mismatch)
                self.assertEqual(current[start]['status'], 'equal')
                self.assertEqual(current[start]['source'], 'RE-010-node115-router-cleanup-ranges')
        self.assertEqual(current['0x4200d90']['source'], 'RE-010-i3924-range-endpoints')
        handlers = [r for r in current.values() if r['source'] == 'RE-010-node115-dispatch-handler-frames']
        self.assertEqual((len(handlers), sum(int(r['bytes']) for r in handlers)), (26, 14552))


if __name__ == '__main__':
    unittest.main()
