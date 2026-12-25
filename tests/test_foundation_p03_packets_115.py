'''The packets of foundation-p03: committed bodies against node #115, and their registry rows (Issue #3906).'''
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / 'research/work-items'
PACKETS = {
    'RE-001-node115-foundation-l1map-iter-eq': (40, 72045),
    'RE-001-node115-foundation-l1map-iter-cmp': (59, 106083),
    'RE-001-node115-foundation-drop-layouts': (88, 12421),
    'RE-001-node115-foundation-status-line-writers': (2, 1144),
}


class FoundationP03Packets(unittest.TestCase):
    def test_recorded_bodies(self):
        for name, (count, size) in PACKETS.items():
            with self.subTest(name):
                done = subprocess.run([sys.executable, '-B', str(ITEMS / name / 'rebuild.py'), '--recorded'],
                                      capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn(f'{count} functions, {size} bytes', done.stdout)
                self.assertIn(f'{count} bit flips, {count} one-byte shifts', done.stdout)

    def test_registry_rows(self):
        shard = json.loads((ROOT / 'research/byte-windows/foundation-p03.json').read_text())['windows']
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text())['evidence_sha256']
        for name in PACKETS:
            with self.subTest(name):
                path = f'research/work-items/{name}/records.json'
                blob = (ROOT / path).read_bytes()
                self.assertEqual(pins[path], hashlib.sha256(blob).hexdigest())
                records = json.loads(blob)['records']
                rows = [w.get('prior_candidate') or w for w in shard if (w.get('prior_candidate') or w)['evidence'] == path]
                self.assertTrue(rows)
                for w in rows:
                    r = records[w['relocations']['pointer'][1]]
                    self.assertEqual((w['start'], w['end'], w['source']['offset']), (r['start'], r['end'], r['source_offset']))


if __name__ == '__main__':
    unittest.main()
