"""Static checks of RE-009-node115-abci-owned-iterator-drop."""
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-008-alt-state-decoders'))
import byte_progress  # noqa: E402
import census  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-009-node115-abci-owned-iterator-drop'
STARTS = [0x2931280, 0x2931790, 0x2931d00, 0x53dab20, 0x53db030]


class OwnedIteratorDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((PACKET / 'census.json').read_text())['records']
        cls.pool = (PACKET / 'bodies.bin').read_bytes()
        cls.t = census.Target()

    def compare(self, row, delta=0, other=False):
        off = 242 - row['source_offset'] if other else row['source_offset']
        return byte_progress.compare(self.pool[off:off + 242], self.t.read(row['start'] + delta, 242),
                                     row['relocations'])['relocation_qualified']

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-alt-state-decoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'plan.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_five_copies_match(self):
        self.assertEqual([r['start'] for r in self.rows], STARTS)
        self.assertTrue(all(self.compare(r) for r in self.rows))

    def test_other_row_width_and_moved_extent_fail(self):
        for r in self.rows:
            self.assertFalse(self.compare(r, other=True), hex(r['start']))
            self.assertFalse(self.compare(r, delta=1), hex(r['start']))

    def test_operands_reach_the_recorded_destinations(self):
        for r in self.rows:
            found = []
            for f in r['relocations']:
                at = r['start'] + f['offset']
                found.append(at + 4 + struct.unpack('<i', self.t.read(at, 4))[0])
            self.assertEqual(found, r['destinations'], hex(r['start']))
            tree, row = found[0], found[1]
            self.assertEqual([found.count(tree), found.count(row)], [1, 3])


if __name__ == '__main__':
    unittest.main()
