"""Fail-closed controls for packet_cell_layouts_x4x5_static readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import packet_cell_layouts_x4x5_static as subject

def sec(name='.rela.dyn', typ=4, flags=2, addr=0x402000, off=0x2000, size=24):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}
def blob(*chunks):
    data = bytearray(0x4000)
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)

RELA = struct.pack('<QQq', 0x500000, 8, 0x401000)
DATA = blob((0x2000, RELA))
class PacketCellLayoutsSectionExactTests(unittest.TestCase):
    def setUp(self):
        self.orig = subject.sections
    def tearDown(self):
        subject.sections = self.orig
    def use(self, secs):
        subject.sections = lambda data: secs
    def test_valid_readers(self):
        self.use([sec()])
        self.assertEqual(subject.rela_entries(DATA),
                         {0x500000: [(8, 0x401000)]})
        self.assertEqual(subject.relative_map(DATA), {0x500000: 0x401000})
    def test_duplicate_rela_refused(self):
        self.use([sec(off=0x3000), sec()])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_tail_not_dropped(self):
        self.use([sec(size=25)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_wrong_type_refused(self):
        self.use([sec(typ=1)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_non_alloc_refused(self):
        self.use([sec(flags=0)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_truncated_refused(self):
        self.use([sec(size=24 * 400)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_duplicate_relative_offset_refused(self):
        data = blob((0x2000, RELA + RELA))
        self.use([sec(size=48)])
        with self.assertRaises(ValueError): subject.relative_map(data)
    def test_slot_duplicate_rows_refused(self):
        rows = b''.join(struct.pack('<QQq', slot, 8, 0x401000)
                        for slot in subject.SLOTS.values())
        first = next(iter(subject.SLOTS.values()))
        data = blob((0x2000, rows + struct.pack('<QQq', first, 8, 0x402000)))
        self.use([sec(size=len(rows) + 24)])
        with self.assertRaises(ValueError): subject.slots(data)
if __name__ == '__main__':
    unittest.main()
