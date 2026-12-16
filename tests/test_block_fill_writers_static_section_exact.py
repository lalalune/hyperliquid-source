"""Fail-closed controls for block_fill_writers_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import block_fill_writers_static as subject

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
TEXT = sec('.text', 1, 6, 0x400000, 0x2000, 16)

class BlockFillWritersSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_read_sized_and_to_section_end(self):
        self.use([TEXT])
        self.assertEqual(subject.read(0x400000, DATA, 8),
                         (0x2000, RELA[:8]))
        self.assertEqual(subject.read(0x400008, DATA),
                         (0x2008, RELA[8:16]))
    def test_valid_rip_references(self):
        self.use([TEXT])
        self.assertEqual(subject.rip_references(DATA, 0x401000), [])
    def test_read_span_past_section_end_refused(self):
        # A span crossing the section end must refuse instead
        # of returning neighbouring bytes.
        self.use([TEXT])
        with self.assertRaises(ValueError):
            subject.read(0x400008, DATA, 16)
    def test_read_non_alloc_section_refused(self):
        self.use([sec('.debug', 1, 0, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
    def test_read_truncated_section_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA)
    def test_read_bool_or_negative_span_refused(self):
        self.use([TEXT])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, True)
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, -1)
        with self.assertRaises(ValueError):
            subject.read(True, DATA, 8)
    def test_read_non_alloc_overlap_does_not_block_alloc(self):
        self.use([TEXT, sec('.debug_info', 1, 0, 0x400000, 0x2000, 16)])
        self.assertEqual(subject.read(0x400000, DATA, 8),
                         (0x2000, RELA[:8]))
    def test_text_missing_duplicate_wrong_type_refused(self):
        self.use([])
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x401000)
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), TEXT])
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x401000)
        self.use([sec('.text', 4, 6, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x401000)
        self.use([sec('.text', 1, 0, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x401000)
    def test_text_alloc_non_exec_refused(self):
        self.use([sec('.text', 1, 2, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x401000)
    def test_text_truncated_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x401000)
    def slot_fixture(self, rela_secs, chunks):
        # the .rela.dyn addend itself is the one qword
        # occurrence of B_SIDE_CALLER in the fixture
        return blob(*chunks), rela_secs
    def test_slot_census_duplicate_slot_refused(self):
        entries = b''.join([
            struct.pack('<QQq', subject.B_SIDE_SLOT, 8,
                        subject.B_SIDE_CALLER),
            struct.pack('<QQq', subject.B_SIDE_SLOT, 8, 0x1234)])
        data, secs = self.slot_fixture(
            [TEXT, sec(size=48)], [(0x2000, entries)])
        self.use(secs)
        with self.assertRaises(ValueError):
            subject.slot_census(data)
    def test_slot_census_other_rela_duplicate_refused(self):
        main = struct.pack('<QQq', subject.B_SIDE_SLOT, 8,
                           subject.B_SIDE_CALLER)
        hidden = struct.pack('<QQq', subject.B_SIDE_SLOT, 8, 0x1234)
        data, secs = self.slot_fixture(
            [TEXT, sec(), sec('.rela.plt', 4, 2, 0x403000, 0x3000, 24)],
            [(0x2000, main), (0x3000, hidden)])
        self.use(secs)
        with self.assertRaises(ValueError):
            subject.slot_census(data)
    def test_slot_census_missing_neighbour_refused(self):
        main = struct.pack('<QQq', subject.B_SIDE_SLOT, 8,
                           subject.B_SIDE_CALLER)
        data, secs = self.slot_fixture([TEXT, sec()], [(0x2000, main)])
        self.use(secs)
        with self.assertRaises(ValueError):
            subject.slot_census(data)
    def test_malformed_and_missing_field_rows_refused(self):
        bad = sec('.text', 1, 6, '0x400000', 0x2000, 16)
        self.use([bad])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['flags']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x401000)
        row = sec(); del row['name']
        with self.assertRaises(ValueError):
            subject._exact_section(DATA, [row], '.rela.dyn', 4, 0x2)
        row = sec(); del row['size']
        with self.assertRaises(ValueError):
            subject._exact_section(DATA, [row], '.rela.dyn', 4, 0x2)

if __name__ == '__main__':
    unittest.main()
