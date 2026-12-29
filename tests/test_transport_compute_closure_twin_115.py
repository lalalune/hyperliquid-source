"""Committed-artifact checks for RE-012-node115-compute-closure-twin."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-compute-closure-twin'


class ComputeClosureTwin(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-compute-closure-twin/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'check.py', 'offline.log', 'records.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_check_reproduces_records(self):
        node = ROOT / 'artifacts/node/115/hl-node'
        if not node.exists():
            self.skipTest('node artifact unavailable')
        out = subprocess.run([sys.executable, '-B', str(PACKET / 'check.py')], capture_output=True, text=True, check=True)
        rows = [json.loads(line) for line in out.stdout.splitlines()]
        self.assertEqual([(r['start'], r['bytes']) for r in rows], [('0x5ab2500', 239), ('0x5a35410', 99)])
        self.assertTrue(all(r['relocation_qualified'] and r['referents_consistent'] and r['call_sites_equal_canonical']
                            for r in rows))


if __name__ == '__main__':
    unittest.main()
