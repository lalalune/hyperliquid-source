"""Independent #115 calendar-hour caller and conversion failure checks."""
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-foundation-hour'
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest


class HourFormatterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image()
        cls.report = json.loads((PACKET / 'records.json').read_bytes())
        cls.raw = (PACKET / 'unlinked.bin').read_bytes()
        cls.placed = (PACKET / 'linked.bin').read_bytes()

    def read(self, address, size):
        i = self.image.offset(address)
        self.assertEqual(self.image.offset(address + size - 1), i + size - 1)
        return self.image.blob[i:i+size]

    def test_hour_calls_and_error_dispatch(self):
        self.assertEqual(self.report['target_sha256'], SHA256)
        self.assertEqual(self.image.exact_fde(0x1567ad0), (0x1567ad0, 0x1567b94))
        sites = set()
        self.assertEqual(len(self.report['callers']), 11)
        for owner, edges in self.report['callers'].items():
            for address in edges:
                pc = int(address, 16)
                sites.add(pc)
                start, end = self.image.fde(pc)
                self.assertEqual(start, int(owner, 16))
                self.assertLessEqual(pc+6, end)
                opcode, disp = struct.unpack('<2si', self.read(pc, 6))
                self.assertEqual((opcode, pc+6+disp), (b'\xff\x15', 0x64e0f58))
        self.assertEqual(len(sites), 28)
        reloc = self.image.relative()
        self.assertEqual(reloc[0x64e0f58], 0x1567ad0)
        self.assertEqual(self.read(0x63fe860, 24), struct.pack('<3Q', 0, 0, 1))
        self.assertEqual(reloc[0x63fe878], 0x155c410)
        self.assertEqual(reloc[0x63fe8f8], 0x1457040)
        self.assertEqual([reloc[x] for x in (0x6407910, 0x6407918, 0x6407920, 0x64df720)],
                         [0x1686bd0, 0x1686b70, 0x168aa10, 0x167fa70])
        negative = self.report['negative']['0x155c410']
        self.assertEqual((len(bytes.fromhex(negative['source_hex'])), negative['target_size']),
                         (291, 293))

    def test_relink_complete_debug_and_reference_bodies(self):
        layouts = ((0x155c410, 293, (35, 82, 110, 137, 203, 223, 248, 271)),
                   (0x15eb8a0, 21, (6, 17)))
        self.assertEqual((len(self.raw), len(self.placed)), (314, 314))
        offset = 0
        for row, (start, size, fields) in zip(self.report['formatter']['records'], layouts, strict=True):
            self.assertEqual(self.image.exact_fde(start), (start, start+size))
            self.assertEqual((row['start'], row['end'], row['source_offset']),
                             (start, start+size, offset))
            source = self.raw[offset:offset+size]
            target = self.read(start, size)
            self.assertEqual(digest(source), row['unlinked_sha256'])
            masks = row['unlinked_relocations']
            self.assertEqual(compare(source, target, masks), row['comparison'])
            self.assertEqual(tuple(f['offset'] for f in masks), fields)
            rebuilt = bytearray(source)
            for pos, binding in zip(fields, row['bindings'], strict=True):
                self.assertEqual((binding['offset'], binding['addend']), (pos, -4))
                self.assertEqual(source[pos:pos+4], bytes(4))
                disp = binding['destination'] - (start+pos+4)
                struct.pack_into('<i', rebuilt, pos, disp)
                redirected = bytearray(target)
                struct.pack_into('<i', redirected, pos, disp+1)
                self.assertTrue(compare(source, redirected, masks)['relocation_qualified'])
                self.assertNotEqual(redirected, target)
            self.assertEqual(rebuilt, self.placed[offset:offset+size])
            self.assertEqual(rebuilt, target)
            self.assertEqual(digest(target), row['target_body_sha256'])
            self.assertEqual(digest(rebuilt), row['source_body_sha256'])
            self.assertEqual(row['relocations'], [])
            offset += size

    def test_distinct_try_from_int_error_copies(self):
        original, duplicate = 0x467658, 0x4645bb
        for va in (original, duplicate):
            self.assertEqual(self.read(va, 15), b'TryFromIntError')
        pc = 0x155c410+39
        target = self.read(0x155c410, 293)
        self.assertEqual(pc + struct.unpack_from('<i', target, 35)[0], original)
        redirected = bytearray(target)
        struct.pack_into('<i', redirected, 35, duplicate-pc)
        self.assertEqual([i for i, (x, y) in enumerate(zip(target, redirected)) if x != y], [35, 36])
        self.assertNotEqual(redirected, self.placed[:293])
        self.assertEqual(self.report['formatter']['rejected_literal'], duplicate)
