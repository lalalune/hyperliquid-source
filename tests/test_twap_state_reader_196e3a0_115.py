"""Saved comparison of the TwapState MessagePack readers and the functions built with them."""
import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-twap-state-reader-196e3a0'
READERS = (0x196e3a0, 0x1991010, 0x30a0690, 0x3382be0, 0x4a356d0, 0x4b4cc00)


class TwapStateReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            'twap_reader_census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.census.HERE = PACKET
        cls.doc = cls.census.verify()        # extents, digests, every byte outside the fields, one flip per window
        cls.target = cls.census.Target()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-twap-state-reader-196e3a0/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'compare.py', 'control.log', 'fields.py', 'offline.log', 'plan.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']),
                         (34, 74740, 70378))
        starts = [w['start'] for w in self.doc['windows']]
        self.assertTrue(set(READERS) <= set(starts))
        self.assertEqual(starts, sorted({int(a, 16) for a, *_ in json.loads((PACKET / 'plan.json').read_text())['addresses']}))

    def test_field_names_of_the_target(self):
        """The missing-field paths name t third and n fourth; the unpatched harness has them exchanged."""
        for start in READERS:
            for offset, name in ((6001, b'n'), (6028, b't'), (6367, b't'), (6475, b'n')):
                field, = struct.unpack('<i', self.target.read(start + offset, 4))
                self.assertEqual(self.target.read(start + offset + 4 + field, 1), name, hex(start + offset))


if __name__ == '__main__':
    unittest.main()
