"""Committed evidence check for RE-007-node115-exchange-mark-negative (issue #3919)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-node115-exchange-mark-negative'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'


class Packet(unittest.TestCase):
    def test_committed_bodies(self):
        run = subprocess.run([sys.executable, '-B', 'verify.py'], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('PASS 2 windows, 1224 B', run.stdout)

    def test_relocation_qualified_and_bit_flips(self):
        doc = json.loads((PACKET / 'records.json').read_text())
        blob = (PACKET / 'bodies.bin').read_bytes()
        node = TARGET.read_bytes()
        text_off = 0x1418300 - 0x1419300  # .text file offset minus address (LOAD segment 2)
        for rec in doc['records']:
            n = rec['end'] - rec['start']
            body = blob[rec['source_offset']:rec['source_offset'] + n]
            target = node[rec['start'] + text_off:rec['end'] + text_off]
            self.assertTrue(byte_progress.compare(body, target, rec['relocations'])['relocation_qualified'])
            masked = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + r['width'])}
            free = next(i for i in range(n) if i not in masked)
            for mutate in ('source', 'target'):
                a, b = bytearray(body), bytearray(target)
                (a if mutate == 'source' else b)[free] ^= 1
                self.assertFalse(byte_progress.compare(bytes(a), bytes(b), rec['relocations'])['relocation_qualified'])

    def test_registered_once(self):
        windows = [w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115']
        for rec in json.loads((PACKET / 'records.json').read_text())['records']:
            hits = [w for w in windows if w['start'] < rec['end'] and w['end'] > rec['start']]
            self.assertEqual([(w['id'], w['start'], w['end']) for w in hits], [(rec['id'], rec['start'], rec['end'])])


if __name__ == '__main__':
    unittest.main()
