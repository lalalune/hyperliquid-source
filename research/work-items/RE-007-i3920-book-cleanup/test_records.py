#!/usr/bin/env python3
"""Independent, stdlib-only checks on #115 and the recorded cleanup paths."""
import hashlib
import json
import struct
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sha(body):
    return hashlib.sha256(body).hexdigest()


class Cleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE/'records.json').read_bytes())
        cls.image = Path('artifacts/node/115/hl-node').read_bytes()
        if sha(cls.image) != SHA or cls.report['target_sha256'] != SHA:
            raise ValueError('wrong target')
        # Use file-backed PT_LOADs independently of the section-based verifier.
        start, = struct.unpack_from('<Q', cls.image, 32)
        width, count = struct.unpack_from('<HH', cls.image, 54)
        cls.loads = []
        for i in range(count):
            typ, flags, off, va, _, size = struct.unpack_from('<IIQQQQ', cls.image, start+i*width)
            if typ == 1:
                cls.loads.append((va, va+size, off, flags))
        cls.rows = {profile: {r['start']: r for r in cls.report[profile]['rows']}
                    for profile in ('perp', 'spot', 'trees', 'append')}

    def read(self, address, length, executable=False):
        (offset, flags), = [(base+address-va, flags) for va, end, base, flags in self.loads
                            if va <= address and address + length <= end]
        if executable:
            self.assertEqual(flags & 1, 1)
        return self.image[offset:offset+length]

    def call(self, row, offset, expected, landing):
        addr = row['start']+offset
        op, delta = struct.unpack('<Bi', self.read(addr, 5, True))
        self.assertEqual((op, addr+5+delta), (0xe8, expected))
        edge, = [r for r in row['relocations'] if r['offset'] == offset+1]
        self.assertEqual((edge['kind'], edge['destination']), (4, expected))
        for side in ('source', 'target'):
            sites = row['frames'][side]['sites']
            entry, = [(pad, action) for lo, size, pad, action in sites
                      if lo <= offset and offset+5 <= lo+size]
            self.assertEqual(entry, landing)

    def test_snapshot(self):
        distinct = {}
        for rows in self.rows.values():
            for addr, row in rows.items():
                target = self.read(addr, row['end']-addr, True)
                self.assertEqual((target.hex(), sha(target)), (row['target_hex'], row['target_sha256']))
                source = bytes.fromhex(row['source_hex'])
                self.assertEqual(sha(source), row['source_sha256'])
                self.assertEqual(len(source), len(target))
                self.assertEqual(distinct.setdefault(addr, source), source)
                frames = row['frames']
                if frames['full_lsda'] is not None:
                    lsda = bytes.fromhex(frames['full_lsda'])
                    self.assertEqual(lsda, self.read(frames['target']['lsda_va'], len(lsda)))
        self.assertEqual((len(distinct), sum(map(len, distinct.values()))), (38, 12902))

    def test_constructor_landing_pads(self):
        for name, addr, slow, index, pair in (
            ('perp', 0x38cca40, 0x3f11000, 0x38eea60, 0x38ed080),
            ('spot', 0x23e6390, 0x26a0430, 0x242cc40, 0x242d670),
        ):
            rows = self.rows[name]
            for offset, callee, landing in ((432, slow, (442, 0)), (450, index, (471, 1)),
                                            (458, pair, (471, 1)), (466, 0x63f0a50, (0, 0))):
                self.call(rows[addr], offset, callee, landing)
            self.assertEqual([rows[v]['end']-v for v in (slow, index)], [83, 180])

    def test_remaining_side_after_unwind(self):
        perp = self.rows['perp'][0x38ed080]
        self.call(perp, 30, 0x38f0490, (43, 0))
        self.call(perp, 59, 0x38f0490, (72, 1))
        spot = self.rows['spot'][0x242d670]
        for offset in (101, 265):
            self.call(spot, offset, 0x24fa0d0, (365, 0))
        for offset in (166, 341):
            self.call(spot, offset, 0x2480ed0, (360, 0))
        self.call(spot, 409, 0x24296d0, (422, 1))

    def test_failed_growth_drops_complete_book(self):
        rows = self.rows['append']
        self.call(rows[0x3f10940], 18, 0x38cca40, (0, 0))
        self.call(rows[0x3f10940], 95, 0x3f45b50, (108, 1))
        self.call(rows[0x3f45b50], 21, 0x3f20150, (656, 0))
        self.call(rows[0x3f20150], 235, 0x3f45ea0, (248, 1))
        # Within this build the 254-byte array fits full-book cleanup only.
        self.assertNotIn(0x38ed080, rows)
        gap, = [g for g in self.report['append']['gaps'] if g['start'] == 0x38ed080]
        self.assertEqual((gap['source_length'], gap['target_length']), (254, 78))
        self.assertEqual(gap['source_hex'], rows[0x3f20150]['source_hex'])
        self.assertEqual(gap['target_hex'], self.rows['perp'][0x38ed080]['target_hex'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
