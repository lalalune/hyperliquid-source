"""RE-001 #3914: capped BOLE reserve change of node #115 (0x2bb98a0)."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-001-node115-bole-capped-change-2bb98a0'
NODE = ROOT / 'artifacts/node/115/hl-node'
sha = lambda b: hashlib.sha256(b).hexdigest()


def node_bytes(start, end):
    """Bytes of the node at a virtual address, read through the program headers."""
    with NODE.open('rb') as f:
        head = f.read(64)
        table, = struct.unpack_from('<Q', head, 32)
        size, count = struct.unpack_from('<HH', head, 54)
        for i in range(count):
            f.seek(table + i * size)
            kind, _, offset, va, _, length = struct.unpack('<IIQQQQ', f.read(40))
            if kind == 1 and va <= start and end <= va + length:
                f.seek(offset + start - va)
                return f.read(end - start)
    raise AssertionError('address not mapped')


class CappedChange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = json.loads((PACKET / 'census.json').read_text())
        cls.row, = cls.census['records']
        cls.body = (PACKET / 'bodies.bin').read_bytes()

    def test_packet_is_complete(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip('*') for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/l1_map/entry.rs', 'harness/base/src/l1_map/mod.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/collect-objects.sh', 'harness/l1/Cargo.toml', 'harness/l1/src/bole/capped.rs', 'harness/l1/src/bole/company.rs', 'harness/l1/src/bole/health.rs', 'harness/l1/src/bole/mod.rs', 'harness/l1/src/bole/types.rs', 'harness/l1/src/lib.rs', 'offline.log', 'verify.py'})
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)
        for name, digest in self.census['inputs'].items():
            self.assertEqual(sha((PACKET / 'harness' / name).read_bytes()), digest, name)

    def test_extent_and_digests(self):
        row = self.row
        self.assertEqual((row['start'], row['end']), (0x2bb98a0, 0x2bba0f5))
        self.assertEqual(len(self.body), 2133)
        self.assertEqual(sha(self.body), row['source_body_sha256'])

    @unittest.skipUnless(NODE.is_file() and NODE.stat().st_size > 1 << 20, 'node artifact not present')
    def test_equal_outside_relocation_fields(self):
        row = self.row
        target = node_bytes(row['start'], row['end'])
        self.assertEqual(sha(target), row['target_body_sha256'])
        got = compare(self.body, target, row['relocations'])
        self.assertTrue(got['relocation_qualified'])
        self.assertEqual((got['raw_equal_bytes'], got['relocation_bytes'], got['non_relocation_bytes']), (2037, 104, 2029))
        # corruption control: every changed byte outside the fields is noticed
        fields = {r['offset'] + i for r in row['relocations'] for i in range(4)}
        for i in range(0, len(target), 7):
            if i not in fields:
                bad = bytearray(self.body)
                bad[i] ^= 0x40
                self.assertFalse(compare(bytes(bad), target, row['relocations'])['relocation_qualified'], i)


if __name__ == '__main__':
    unittest.main()
