"""Fail-closed controls for packet_cell_context_static readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import packet_cell_context_static as subject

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
SYM = sec('.dynsym', 11, 2, 0x401000, 0x1000, 24)
STR = sec('.dynstr', 3, 2, 0x401100, 0x1100, 5)
SYMDATA = blob((0x1000, struct.pack('<I', 1)), (0x1100, b'\0foo\0'))

class PacketCellContextSectionExactTests(unittest.TestCase):
    def setUp(self):
        self.orig = subject.sections
        self.orig_slots = subject.SLOTS
        self.orig_targets = subject.SLOT_TARGETS
    def tearDown(self):
        subject.sections = self.orig
        subject.SLOTS = self.orig_slots
        subject.SLOT_TARGETS = self.orig_targets
    def use(self, secs):
        subject.sections = lambda data: secs
    def test_valid_readers(self):
        self.use([sec()])
        self.assertEqual(subject.rela_entries(DATA),
                         {0x500000: [(8, 0, 0x401000)]})
        self.assertEqual(subject.relative_map(DATA), {0x500000: 0x401000})
        subject.SLOTS = {'alloc': 0x500000}
        subject.SLOT_TARGETS = {}
        self.assertEqual(subject.slots(DATA)['alloc']['target'], '0x401000')
        self.use([SYM, STR])
        self.assertEqual(subject.dynsym_name(SYMDATA, 0), 'foo')
        text = sec('.text', 1, 6, 0x400000, 0x2000, 4)
        self.use([text])
        self.assertEqual(subject.text_section(DATA), (0x400000, RELA[:4]))
    def test_duplicate_rela_refused(self):
        self.use([sec(off=0x3000), sec()])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_wrong_type_or_non_alloc_refused(self):
        self.use([sec(typ=1)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
        self.use([sec(flags=0)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_truncated_or_partial_entry_refused(self):
        self.use([sec(size=24 * 400)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
        self.use([sec(size=25)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_duplicate_relative_refused(self):
        data = blob((0x2000, RELA + struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(size=48)])
        with self.assertRaises(ValueError): subject.relative_map(data)
    def test_duplicate_slot_rows_refused(self):
        data = blob((0x2000, RELA + struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(size=48)])
        subject.SLOTS = {'alloc': 0x500000}
        subject.SLOT_TARGETS = {}
        with self.assertRaises(ValueError): subject.slots(data)
    def test_dynsym_duplicate_section_refused(self):
        self.use([sec('.dynsym', 11, 2, 0x401000, 0x1200, 24), SYM, STR])
        with self.assertRaises(ValueError):
            subject.dynsym_name(SYMDATA, 0)
    def test_dynsym_index_out_of_range_refused(self):
        self.use([SYM, STR])
        with self.assertRaises(ValueError):
            subject.dynsym_name(SYMDATA, 5)
        with self.assertRaises(ValueError):
            subject.dynsym_name(SYMDATA, -1)
    def test_dynstr_name_offset_out_of_range_refused(self):
        data = blob((0x1000, struct.pack('<I', 100)), (0x1100, b'\0foo\0'))
        self.use([SYM, STR])
        with self.assertRaises(ValueError): subject.dynsym_name(data, 0)
    def test_dynstr_unterminated_name_refused(self):
        data = blob((0x1000, struct.pack('<I', 1)), (0x1100, b'\0foo'))
        self.use([SYM, sec('.dynstr', 3, 2, 0x401100, 0x1100, 4)])
        with self.assertRaises(ValueError): subject.dynsym_name(data, 0)
    def test_scoped_census_duplicate_data_rel_ro_refused(self):
        dr = sec('.data.rel.ro', 1, 3, 0x403000, 0x3000, 32)
        self.use([sec(), sec('.data.rel.ro', 1, 3, 0x403000, 0x3100, 32), dr])
        with self.assertRaisesRegex(ValueError, 'exactly one .data.rel.ro'):
            subject.scoped_location_census(DATA)
    def test_text_section_duplicate_text_refused(self):
        text = sec('.text', 1, 6, 0x400000, 0x2000, 16)
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), text])
        with self.assertRaisesRegex(ValueError, 'exactly one .text'):
            subject.text_section(DATA)
if __name__ == '__main__':
    unittest.main()
