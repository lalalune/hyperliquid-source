"""Fail-closed controls for map_insert_static readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import map_insert_static as subject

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

class MapInsertSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_readers(self):
        self.use([sec()])
        self.assertEqual(subject._relocations(DATA),
                         {0x500000: {'type': 8, 'symbol': 0, 'addend': 0x401000}})
        self.use([SYM, STR])
        self.assertEqual(subject._dynsym_names(SYMDATA), {0: 'foo'})
        # a direct call occupying the last 5 bytes of .text is counted
        call = b'\xe8' + struct.pack('<i', 0x474b620 - (0x400000 + 11) - 5)
        data = blob((0x2000, b'\x90' * 11 + call))
        self.use([sec('.text', 1, 6, 0x400000, 0x2000, 16)])
        self.assertEqual(subject.direct_call_census(data, (0x474b620,)),
                         {'0x474b620': ['0x40000b']})
    def test_duplicate_rela_refused(self):
        self.use([sec(off=0x3000), sec()])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_wrong_type_or_non_alloc_refused(self):
        self.use([sec(typ=1)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
        self.use([sec(flags=0)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_truncated_or_partial_entry_refused(self):
        self.use([sec(size=24 * 400)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
        self.use([sec(size=25)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_duplicate_relocation_slot_refused(self):
        data = blob((0x2000, RELA + struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(size=48)])
        with self.assertRaises(ValueError): subject._relocations(data)
    def test_sht_rel_section_refused(self):
        self.use([sec(), sec('.rel.dyn', 9, 2, 0x403000, 0x3000, 16)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_dynsym_duplicate_section_refused(self):
        self.use([sec('.dynsym', 11, 2, 0x401000, 0x1200, 24), SYM, STR])
        with self.assertRaises(ValueError): subject._dynsym_names(SYMDATA)
    def test_dynsym_partial_entry_refused(self):
        self.use([sec('.dynsym', 11, 2, 0x401000, 0x1000, 25), STR])
        with self.assertRaises(ValueError): subject._dynsym_names(SYMDATA)
    def test_dynstr_name_offset_out_of_range_refused(self):
        data = blob((0x1000, struct.pack('<I', 100)), (0x1100, b'\0foo\0'))
        self.use([SYM, STR])
        with self.assertRaises(ValueError): subject._dynsym_names(data)
    def test_dynstr_unterminated_name_refused(self):
        data = blob((0x1000, struct.pack('<I', 1)), (0x1100, b'\0foo'))
        self.use([SYM, sec('.dynstr', 3, 2, 0x401100, 0x1100, 4)])
        with self.assertRaises(ValueError): subject._dynsym_names(data)
    def test_direct_call_census_duplicate_text_refused(self):
        text = sec('.text', 1, 6, 0x400000, 0x2000, 16)
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), text])
        with self.assertRaisesRegex(ValueError, 'exactly one .text'):
            subject.direct_call_census(DATA, (0x474b620,))
if __name__ == '__main__':
    unittest.main()
