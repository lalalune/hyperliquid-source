"""Fail-closed controls for builder_wrapper_identities_static readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import builder_wrapper_identities_static as subject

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

class BuilderWrapperSectionExactTests(unittest.TestCase):
    def setUp(self):
        self.orig = subject.sections
    def tearDown(self):
        subject.sections = self.orig
    def use(self, secs):
        subject.sections = lambda data: secs
    def test_valid_readers(self):
        self.use([sec()])
        self.assertEqual(subject.relocations(DATA),
                         {0x500000: [(8, 0, 0x401000)]})
        self.assertEqual(
            subject.relative_at({0x500000: [(8, 0, 0x401000)]}, 0x500000),
            0x401000)
        self.use([SYM, STR])
        self.assertEqual(subject.dynsym_name(SYMDATA, 0), 'foo')
    def test_duplicate_rela_refused(self):
        self.use([sec(off=0x3000), sec()])
        with self.assertRaises(ValueError): subject.relocations(DATA)
    def test_rela_wrong_type_refused(self):
        self.use([sec(typ=1)])
        with self.assertRaises(ValueError): subject.relocations(DATA)
    def test_rela_non_alloc_refused(self):
        self.use([sec(flags=0)])
        with self.assertRaises(ValueError): subject.relocations(DATA)
    def test_rela_truncated_refused(self):
        self.use([sec(size=24 * 400)])
        with self.assertRaises(ValueError): subject.relocations(DATA)
    def test_duplicate_relative_refused(self):
        with self.assertRaises(ValueError):
            subject.relative_at(
                {0x500000: [(8, 0, 0x401000), (8, 0, 0x402000)]}, 0x500000)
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
    def test_text_census_duplicate_text_refused(self):
        text = sec('.text', 1, 6, 0x400000, 0x2000, 16)
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), text])
        with self.assertRaisesRegex(ValueError, 'exactly one .text'):
            subject.text_census(DATA)
if __name__ == '__main__':
    unittest.main()
