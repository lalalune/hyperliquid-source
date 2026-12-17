"""Offline checks of the committed #115 0x3c154d0 comparison."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, load_registry

PACKET = ROOT / 'research/work-items/RE-004-node115-stake-delta'


class StakeDeltaTests(unittest.TestCase):
    def setUp(self):
        self.record = json.loads((PACKET / 'records.json').read_text())
        self.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        self.target = bytes.fromhex(self.record['target_hex'])

    def test_comparison_and_source_digests(self):
        self.assertEqual(compare(self.source, self.target, self.record['relocations']), self.record['comparison'])
        self.assertTrue(self.record['comparison']['relocation_qualified'])
        self.assertEqual(digest(self.target), self.record['target_body_sha256'])
        for path, expected in self.record['sources'].items():
            self.assertEqual(digest((ROOT / path).read_bytes()), expected)

    def test_unmasked_change_is_rejected(self):
        masked = {r['offset'] + i for r in self.record['relocations'] for i in range(4)}
        for i in set(range(len(self.target))) - masked:
            changed = bytearray(self.target)
            changed[i] ^= 1
            self.assertFalse(compare(self.source, changed, self.record['relocations'])['relocation_qualified'])

    def test_registered_once(self):
        windows = load_registry(ROOT)['windows']
        for start, end, dependency in [(0x3c154d0, 0x3c15802, None), (0x4561f70, 0x4561fd6, 'rust-alloc')]:
            row, = [w for w in windows if w['target'] == 'node115' and w['start'] < end and start < w['end']]
            self.assertEqual((row['start'], row['end'], row.get('dependency')), (start, end, dependency))


if __name__ == '__main__':
    unittest.main()
