"""Offline checks of the committed #115 0x543e100 and 0x543dc50 comparisons."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, load_registry

PACKET = ROOT / 'research/work-items/RE-004-node115-user-slice-volume'
EXTENTS = [(0x543e100, 0x543e5a4), (0x543dc50, 0x543e0f4)]


class UserSliceVolumeTests(unittest.TestCase):
    def setUp(self):
        self.record = json.loads((PACKET / 'records.json').read_text())
        self.bodies = [(row, bytes.fromhex((PACKET / f"{row['start']:x}.hex").read_text()),
                        bytes.fromhex(row['target_hex'])) for row in self.record['functions']]

    def test_comparison_and_source_digests(self):
        self.assertEqual([(row['start'], row['end']) for row, _, _ in self.bodies], EXTENTS)
        for row, source, target in self.bodies:
            self.assertEqual(compare(source, target, row['relocations']), row['comparison'])
            self.assertTrue(row['comparison']['relocation_qualified'])
            self.assertEqual(digest(target), row['target_body_sha256'])
        for path, expected in self.record['sources'].items():
            self.assertEqual(digest((PACKET / path).read_bytes()), expected)

    def test_unmasked_change_is_rejected(self):
        for row, source, target in self.bodies:
            masked = {r['offset'] + i for r in row['relocations'] for i in range(4)}
            for i in set(range(len(target))) - masked:
                changed = bytearray(target)
                changed[i] ^= 1
                self.assertFalse(compare(source, changed, row['relocations'])['relocation_qualified'])

    def test_registered_once(self):
        windows = load_registry(ROOT)['windows']
        for start, end in EXTENTS:
            row, = [w for w in windows if w['target'] == 'node115' and w['start'] < end and start < w['end']]
            self.assertEqual((row['start'], row['end'], row['component']), (start, end, 'fees'))


if __name__ == '__main__':
    unittest.main()
