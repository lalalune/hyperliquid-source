"""RE-009: replay the same stored SST blocks as the offline Rust reader."""
import csv
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import checksum115 as m


ITEMS = Path(__file__).resolve().parents[1] / 'research' / 'work-items'


class StoredChecksumTests(unittest.TestCase):
    def test_rocksdb_trailers(self):
        # reference.cc generated the payload, compression byte and fixed32.
        fixture = (ITEMS / 'RE-009-sst-block-trailer-115' / 'expected.txt').read_bytes()
        self.assertEqual(hashlib.sha256(fixture).hexdigest(),
                         '7d30b37a2b9b83ed10a4f042758f7619cd95a87559b1618307c5c2fa79526d2f')
        seen = []
        for line in fixture.decode('ascii').splitlines():
            fields = dict(field.split('=') for field in line.split())
            kind, n = int(fields['type']), int(fields['length'])
            block = bytes.fromhex(fields['bytes'])
            self.assertEqual(len(block), n + 5)
            if kind != 4:
                continue
            seen.append(n)
            tagged, stored = block[:-4], int.from_bytes(block[-4:], 'little')
            self.assertEqual(m.run_cases([(kind, tagged)], m.build_table()),
                             [(kind, tagged, stored)])
            for index in (0, n, n + 4):  # payload, compression tag, stored high byte
                damaged = bytearray(block)
                damaged[index] ^= 1
                self.assertNotEqual(m.compute_checksum(kind, damaged[:-4]),
                                    int.from_bytes(damaged[-4:], 'little'))
        self.assertEqual(seen, [26, 281])

    def test_type4_boundaries_against_libxxhash(self):
        path = ITEMS / 'RE-009-sst-type4-checksum-115' / 'boundaries.tsv'
        table = m.build_table()
        with path.open(encoding='ascii') as stream:
            rows = list(csv.DictReader(stream, delimiter='\t'))
        self.assertEqual(len(rows), 25)
        for row in rows:
            n = int(row['payload_length'])
            with self.subTest(payload_length=n):
                block = bytes((7 * i + n + 1) & 255 for i in range(n + 1))
                self.assertEqual(m._type4_payload(block[:-1]), int(row['XXH3_64bits'], 16))
                self.assertEqual(m.run_cases([(4, block)], table),
                                 [(4, block, int(row['type4'], 16))])

    def test_independent_reference_detects_wrong_long_helper(self):
        with patch.object(m, '_type4_payload', return_value=0):
            for length in (17, 129, 241, 1025):
                with self.assertRaisesRegex(ValueError, 'model disagrees'):
                    m.run_cases([(4, bytes(length) + b'\x01')], m.build_table())
