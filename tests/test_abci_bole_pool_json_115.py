"""Replay and negative controls of RE-010-node115-abci-bole-pool-json."""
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

PACKET = ROOT / 'research/work-items/RE-010-node115-abci-bole-pool-json'


class BolePoolJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        census.HERE = PACKET
        cls.doc = census.verify()
        cls.t = census.Target()
        cls.pool = (PACKET / 'bodies.bin').read_bytes()

    def body(self, w):
        return self.pool[w['offset']:w['offset'] + w['end'] - w['start']]

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'bole.rs', 'census.json', 'harness.py', 'offline.log', 'plan.json', 'replay.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_windows_are_the_planned_ranges(self):
        plan = json.loads((PACKET / 'plan.json').read_text())
        self.assertEqual({w['start'] for w in self.doc['windows']}, {int(x, 16) for x in plan['targets']})
        self.assertEqual(self.doc['bytes_total'], 36190)
        self.assertTrue(all(w['raw_equal_bytes'] < w['end'] - w['start'] for w in self.doc['windows']))

    def test_moved_extent_is_rejected(self):
        for w in self.doc['windows']:
            n = w['end'] - w['start']
            for off in (-1, 1):
                r = byte_progress.compare(self.body(w), self.t.read(w['start'] + off, n), w['relocations'])
                self.assertFalse(r['relocation_qualified'], hex(w['start']))

    def test_reader_names_its_record(self):
        """The length error of each struct reader loads the text of its own record."""
        pool, user = b'struct BolePool with 22 elements', b'struct UserState with 2 elements'
        want = {0x1f4fd20: pool, 0x407eed0: pool, 0x1f955b0: user, 0x4093ea0: user}
        for start, text in want.items():
            w = next(w for w in self.doc['windows'] if w['start'] == start)
            found = set()
            for r in w['relocations']:
                at = start + r['offset']
                dest = at + 4 + struct.unpack('<i', self.t.read(at, 4))[0]
                if dest in self.t.rel and dest + 8 not in self.t.rel:
                    n = struct.unpack('<Q', self.t.read(dest + 8, 8))[0]
                    if 0 < n < 200:
                        found.add(self.t.read(self.t.rel[dest], n))
            self.assertIn(text, found)

    def test_registered_rows(self):
        rows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['id'].startswith('node115-abci-bole-pool-json-')}
        self.assertEqual({(w['start'], w['end']) for w in rows.values()}, {(w['start'], w['end']) for w in self.doc['windows']})


if __name__ == '__main__':
    unittest.main()
