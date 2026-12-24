"""RE-010 #3917: saved comparison of the block event recorders and their end-of-block drain 0x51fd0d0."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3917-block-event-drain'
START = 0x51fd0d0
# Call offset of each batch writer, in recorder slot order, with the writer that RE-012-i3927-block-event-lines found.
WRITERS = [(0x262, 0x4e3cf00), (0x500, 0x4e3ad40), (0x7c4, 0x4e3a3e0), (0xa5a, 0x4e3d0e0), (0xd06, 0x4e398a0),
           (0xfc3, 0x4e3d4a0), (0x1241, 0x4e3c3c0), (0x14c1, 0x4e39c60)]


class BlockEventDrain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        saved = list(sys.path)
        spec = importlib.util.spec_from_file_location('block_event_drain', PACKET / 'census.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        sys.path[:] = saved
        cls.census = module.census
        cls.doc = cls.census.verify()
        cls.target = cls.census.Target()

    def test_window(self):
        self.assertEqual([(w['start'], w['end']) for w in self.doc['windows']],
                         [(0x51affa0, 0x51b04b3), (0x51b0ea0, 0x51b13a3), (0x51b2500, 0x51b2a13), (0x51b3c20, 0x51b4123),
                          (0x51ca170, 0x51ca4d8), (0x51ca4e0, 0x51ca7c4), (0x51ca7d0, 0x51cab05), (0x51cab10, 0x51cae90),
                          (0x51cae90, 0x51cb28f), (0x51ce9b0, 0x51cee15), (0x51cee20, 0x51cf35c),
                          (0x51f9c70, 0x51fa79a), (0x51fa7a0, 0x51fb303), (0x51fb4a0, 0x51fbe08), (START, 0x51fe96d)])

    def test_send_element_widths(self):
        # The by-block arm scales the length by the element size: imul reg, reg, size, or 5 * 64 for the fill.
        for start, end, size in ((0x51ca170, 0x51ca4d8, 0x58), (0x51ca4e0, 0x51ca7c4, 0xf8), (0x51ca7d0, 0x51cab05, 0x128),
                                 (0x51cae90, 0x51cb28f, 0xe8), (0x51fb4a0, 0x51fbe08, 0xc8)):
            raw = self.target.read(start, end - start)
            wide = [struct.unpack_from('<i', raw, i + 3)[0] for i in range(len(raw) - 7) if raw[i + 1] == 0x69 and raw[i] in (0x48, 0x49, 0x4c, 0x4d)]
            narrow = [raw[i + 3] for i in range(len(raw) - 4) if raw[i + 1] == 0x6b and raw[i] in (0x48, 0x49, 0x4c, 0x4d)]
            self.assertIn(size, wide + narrow)

    def test_builder_part_vtables(self):
        # drop glue of the builder part, then its size and alignment: the part the order entry drops through 0x51c7b90
        for vtable in (0x64a3ad8, 0x64a3e28):
            self.assertEqual(self.target.rel[vtable], 0x51c7b90)
            self.assertEqual(struct.unpack('<QQ', self.target.read(vtable + 8, 16)), (56, 8))

    def test_entries_are_tail_called(self):
        for site, entry in ((0x51f9cdb, 0x51ce9b0), (0x51fa80b, 0x51ce9b0), (0x51f9fab, 0x51cee20), (0x51faa2a, 0x51cee20)):
            raw = self.target.read(site, 6)
            self.assertEqual(raw[:2], b'\xff\x25')
            self.assertEqual(self.target.rel[site + 6 + struct.unpack('<i', raw[2:])[0]], entry)

    def test_dispatcher_slots(self):
        # Both dispatchers: book diff, order, TWAP, three slots that only release, then one side of a match.
        for start, at, slots in ((0x51f9c70, 0x2e, [0x226, 0x320, 0x50, 0x37, 0x37, 0x37, 0x71]),
                                 (0x51fa7a0, 0x2e, [0x17f, 0x26f, 0x50, 0x37, 0x37, 0x37, 0x71])):
            code = self.target.read(start, at)
            table = start + at + struct.unpack('<i', code[-4:])[0]
            self.assertEqual([table + d - start for d in struct.unpack('<7i', self.target.read(table, 28))], slots)

    def test_oracle_entry(self):
        code = self.target.read(0x51fb4a0, 0x968)
        # Return unless the name at +0x378 is there; the market line at +0x9f0; the recorder in slot 6 of the drain's order.
        self.assertEqual(code[0x14:0x1d], b'\x31\xc0\x48\x3b\x82' + struct.pack('<i', 0x378))
        self.assertEqual(code[0x2b:0x32], b'\x4c\x39\xb7' + struct.pack('<i', 0x9f0)[:4])
        self.assertEqual(code[0x4c:0x53], b'\x4c\x39\xb7' + struct.pack('<i', 0x3b0 + 6 * 0xc8))
        # The kinds 0, 1, 2 that are paired with the three lists, and the only caller.
        self.assertEqual(code[0x15f:0x171], b'\x66\xc7\x84\x24\x50\x01\x00\x00\x00\x01\xc6\x84\x24\x52\x01\x00\x00\x02')
        call = self.target.read(0x54d0c73, 6)
        self.assertEqual(call[:2], b'\xff\x15')
        self.assertEqual(self.target.rel[0x54d0c79 + struct.unpack('<i', call[2:])[0]], 0x51fb4a0)

    def test_record_drop_slots(self):
        # tag - 2 selects the slot, words 0 and 1 the last one: return, order change, text, vector, then the plain matches
        for start, slots in ((0x51affa0, 7), (0x51b2500, 7), (0x51b0ea0, 8), (0x51b3c20, 8)):
            code = self.target.read(start, 0x32)
            self.assertEqual(code[0x14:0x18], b'\x48\x83\xe9\x02')
            table = start + 0x32 + struct.unpack('<i', code[0x2e:0x32])[0]
            arms = [table + x - start for x in struct.unpack(f'<{slots}i', self.target.read(table, 4 * slots))]
            self.assertEqual(self.target.read(start + arms[0], 4), b'\x48\x83\xc4\x78')
            self.assertEqual(self.target.read(start + arms[1], 10), b'\x49\xbf' + bytes(7) + b'\x80')
            self.assertEqual(slots == 8, arms[4] == arms[6])

    def test_writers_in_slot_order(self):
        for slot, (offset, writer) in enumerate(WRITERS):
            raw = self.target.read(START + offset, 5)
            self.assertEqual(raw[0], 0xe8)
            self.assertEqual(START + offset + 5 + struct.unpack('<i', raw[1:])[0], writer)
            # lea rdi, [rbx + 0x3b0 + 0xc8 * slot] precedes the call
            lea = b'\x48\x8d\xbb' + struct.pack('<i', 0x3b0 + 0xc8 * slot)
            self.assertIn(lea, self.target.read(START + offset - 0x60, 0x60))


if __name__ == '__main__':
    unittest.main()
