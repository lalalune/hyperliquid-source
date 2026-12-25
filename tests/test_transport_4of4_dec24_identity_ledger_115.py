"""Offline checks of RE-006-node115-transport-4of4-dec24-identity-ledger."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-identity-ledger'
NODE = ROOT / 'artifacts/node/115/hl-node'


def rows():
    head, *lines = (PACKET / 'ledger.tsv').read_text().splitlines()
    return [dict(zip(head.split('\t'), line.split('\t'), strict=True)) for line in lines]


class Ledger(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        listed = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in listed:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in listed}, files - {'MANIFEST.sha256'})

    def test_totals(self):
        table = rows()
        self.assertEqual(len({r['start'] for r in table}), 246)
        self.assertEqual(sum(int(r['bytes']) for r in table), 149919)
        self.assertFalse([r['start'] for r in table if r['code'] == 'open'])
        self.assertEqual({r['start'] for r in table if r['code'] == 'placed'},
                         {'0x1505980', '0x17409d0', '0x4773ef0', '0x4784130', '0x50df4c0'})
        self.assertFalse([r['start'] for r in table if r['unwind'] == 'open'])
        self.assertEqual(len((PACKET / 'unregistered.txt').read_text().split()), 1)

    @unittest.skipUnless(NODE.exists(), 'node #115 binary required')
    def test_table_agrees_with_the_node(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'ledger.py'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, (PACKET / 'offline.log').read_text())


if __name__ == '__main__':
    unittest.main()
