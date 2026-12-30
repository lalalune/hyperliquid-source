"""Offline checks of RE-009-node115-storage-4of4-dec24-identity-ledger."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-storage-4of4-dec24-identity-ledger'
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
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-storage-4of4-dec24-identity-ledger/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'ledger.py', 'ledger.tsv', 'offline.log', 'unregistered.txt'])

    def test_totals(self):
        table = rows()
        self.assertEqual(len({r['start'] for r in table}), 130)
        self.assertEqual(sum(int(r['bytes']) for r in table), 111507)
        self.assertEqual({r['start'] for r in table if r['code'] != 'raw'}, set())
        self.assertNotIn('open', {r['code'] for r in table} | {r['unwind'] for r in table})
        self.assertEqual(len((PACKET / 'unregistered.txt').read_text().split()), 4)

    @unittest.skipUnless(NODE.exists(), 'node #115 binary required')
    def test_table_agrees_with_the_node(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'ledger.py'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, (PACKET / 'offline.log').read_text())


if __name__ == '__main__':
    unittest.main()
