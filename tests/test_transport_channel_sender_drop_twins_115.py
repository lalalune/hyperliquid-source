"""Committed-artifact checks for RE-012-node115-channel-sender-drop-twins."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-channel-sender-drop-twins'
COPIES = ['0x1c54130', '0x22fa5f0', '0x2428dc0', '0x24aa600', '0x26a8640', '0x2775670', '0x2a94a40']


class ChannelSenderDropTwins(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-channel-sender-drop-twins/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'check.py', 'offline.log', 'records.json'])
        lines = (PACKET / 'MANIFEST.sha256').read_text().splitlines()
        self.assertEqual(len(lines), 4)
        for line in lines:
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_records_share_canonical_relocations(self):
        canon = json.loads((ROOT / 'research/work-items/RE-012-node115-channel-forwarder-workers/records.json')
                           .read_text())['records'][4]
        records = json.loads((PACKET / 'records.json').read_text())['records']
        self.assertEqual([hex(r['start']) for r in records], COPIES)
        for r in records:
            self.assertEqual(r['relocations'], canon['relocations'])
            self.assertTrue(r['comparison']['relocation_qualified'])
            self.assertTrue(r['referents_equal_canonical'] and r['call_sites_equal_canonical'])

    def test_check_reproduces_records(self):
        node = ROOT / 'artifacts/node/115/hl-node'
        if not node.exists():
            self.skipTest('node artifact unavailable')
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'check.py')], capture_output=True, text=True, check=True)
        rows = [json.loads(line) for line in out.stdout.splitlines()]
        self.assertEqual([(r['start'], r['bytes']) for r in rows], [(c, 270) for c in COPIES])
        self.assertTrue(all(r['relocation_qualified'] and r['referents_equal_canonical'] for r in rows))


if __name__ == '__main__':
    unittest.main()
