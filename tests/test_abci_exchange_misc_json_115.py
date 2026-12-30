"""Replay and negative controls of RE-009-node115-abci-exchange-misc-json."""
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

PACKET = ROOT / 'research/work-items/RE-009-node115-abci-exchange-misc-json'


class ExchangeMiscJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        census.HERE = PACKET
        cls.doc = census.verify()
        cls.t = census.Target()
        cls.pool = (PACKET / 'bodies.bin').read_bytes()

    def body(self, w):
        return self.pool[w['offset']:w['offset'] + w['end'] - w['start']]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-exchange-misc-json/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'harness.py', 'offline.log', 'plan.json', 'replay.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_windows_are_the_planned_ranges(self):
        plan = json.loads((PACKET / 'plan.json').read_text())
        self.assertEqual({w['start'] for w in self.doc['windows']}, {int(x, 16) for x in plan['targets']})
        self.assertEqual(self.doc['bytes_total'], 32145)
        self.assertTrue(all(w['raw_equal_bytes'] < w['end'] - w['start'] for w in self.doc['windows']))

    def test_moved_extent_is_rejected(self):
        for w in self.doc['windows']:
            n = w['end'] - w['start']
            for off in (-1, 1):
                r = byte_progress.compare(self.body(w), self.t.read(w['start'] + off, n), w['relocations'])
                self.assertFalse(r['relocation_qualified'], hex(w['start']))

    def test_reader_names_its_record(self):
        """The length error of each struct reader loads the text of its own record."""
        want = {0x1e64c80: b'struct ExchangeMisc with 12 elements', 0x40de060: b'struct OutcomeTracker with 21 elements'}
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
        rows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['id'].startswith('node115-abci-exchange-misc-json-')}
        self.assertEqual({(w['start'], w['end']) for w in rows.values()}, {(w['start'], w['end']) for w in self.doc['windows']})


if __name__ == '__main__':
    unittest.main()
