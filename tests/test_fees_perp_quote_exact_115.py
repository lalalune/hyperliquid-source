"""RE-004 #3913: the rebuilt perpetual quote 0x3c15ba0 against node #115."""
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-fees-perp-quote-exact'
WINDOW = 'node115-fees-perp-quote-3c15ba0'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, SIZE = 0x3c15ba0, 2773


def sha(data):
    return hashlib.sha256(data).hexdigest()


def differences(body, fields, target):
    """Positions that differ once every field holds its recorded destination."""
    placed = bytearray(body)
    for r in fields:
        at = r['offset']
        placed[at:at + 4] = (r['destination'] + r['addend'] - START - at).to_bytes(4, 'little', signed=True)
    return [i for i, (a, b) in enumerate(zip(placed, target, strict=True)) if a != b]


class PerpQuote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / 'census.json').read_bytes())
        cls.record, = cls.doc['records']
        cls.body = (PACKET / 'bodies.bin').read_bytes()
        image = ROOT / 'artifacts/node/115/hl-node'
        if not image.exists():
            raise unittest.SkipTest('node #115 is not present')
        blob = image.read_bytes()
        assert sha(blob) == SHA256
        import struct
        offset, = struct.unpack_from('<Q', blob, 32)
        size, count = struct.unpack_from('<HH', blob, 54)
        for i in range(count):
            kind, _, at, va, _, n = struct.unpack_from('<IIQQQQ', blob, offset + i * size)
            if kind == 1 and va <= START < va + n:
                cls.target = blob[at + START - va:at + START - va + SIZE]

    def test_body_equals_target_after_placement(self):
        r = self.record
        self.assertEqual(self.doc['target_sha256'], SHA256)
        self.assertEqual((r['start'], r['end'], len(self.body)), (START, START + SIZE, SIZE))
        self.assertEqual(sha(self.target), r['target_body_sha256'])
        self.assertEqual(sha(self.body), r['source_body_sha256'])
        self.assertEqual(r['unwind'], 'equal with call sites')
        self.assertEqual(len(r['relocations']), 62)
        self.assertEqual(differences(self.body, r['relocations'], self.target), [])

    def test_single_bit_changes_are_rejected(self):
        fields = {i for r in self.record['relocations'] for i in range(r['offset'], r['offset'] + 4)}
        for i in range(0, SIZE):
            if i in fields:
                continue
            bad = bytearray(self.body)
            bad[i] ^= 1 << i % 8
            self.assertEqual(differences(bad, self.record['relocations'], self.target), [i])
        for k, r in enumerate(self.record['relocations']):
            moved = [dict(x) for x in self.record['relocations']]
            moved[k]['destination'] ^= 1
            self.assertTrue(differences(self.body, moved, self.target), r)

    def test_registered_once_without_mismatch(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-fees.json').read_bytes())
        row, = [w for w in shard['windows'] if w['start'] < START + SIZE and START < w['end']]
        self.assertEqual(row['id'], WINDOW)
        self.assertNotIn('comparison_mode', row)
        cur = row
        while cur['source']['body_sha256'] != sha(self.body) and 'prior_candidate' in cur:
            cur = cur['prior_candidate']
        self.assertEqual(cur['source']['body_sha256'], sha(self.body))

    def test_harness_is_vendored_and_safe(self):
        lock = (PACKET / 'harness/Cargo.lock').read_text()
        self.assertNotIn('registry+', lock)
        for name in ('base', 'fees'):
            self.assertIn('#![forbid(unsafe_code)]', (PACKET / f'harness/{name}/src/lib.rs').read_text())
        for path in sorted((PACKET / 'harness').rglob('*.rs')):
            self.assertNotIn('include_bytes!', path.read_text())


if __name__ == '__main__':
    unittest.main()
