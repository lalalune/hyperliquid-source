"""Fail-closed controls for chain_origin_writers_static readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import chain_origin_writers_static as subject

def sec(name='.rela.dyn', typ=4, flags=2, addr=0x402000, off=0x2000, size=24):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}
def blob(*chunks):
    data = bytearray(0x4000)
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)

RELA = struct.pack('<QQq', 0x500000, 8, 0x401000)
PLT = struct.pack('<QQq', 0x500008, 7, 0)
DATA = blob((0x2000, RELA), (0x2100, PLT))
PLTSEC = sec('.rela.plt', 4, 2, 0x402100, 0x2100, 24)
SYM = sec('.dynsym', 11, 2, 0x401000, 0x1000, 24)
STR = sec('.dynstr', 3, 2, 0x401100, 0x1100, 5)
SYMDATA = blob((0x1000, struct.pack('<I', 1)), (0x1100, b'\0foo\0'))

class ChainOriginSectionExactTests(unittest.TestCase):
    def setUp(self):
        self.orig = subject.sections
        self.orig_fde = subject.fde_extents
    def tearDown(self):
        subject.sections = self.orig
        subject.fde_extents = self.orig_fde
    def use(self, secs):
        subject.sections = lambda data: secs
    def test_valid_readers(self):
        self.use([sec(), PLTSEC])
        rows = subject.relocations(DATA)
        self.assertEqual([r['slot'] for r in rows], [0x500000, 0x500008])
        self.use([SYM, STR])
        self.assertEqual(subject.dynsym_name(SYMDATA, 0), 'foo')
    def test_missing_rela_dyn_refused(self):
        self.use([PLTSEC])
        with self.assertRaises(ValueError): subject.relocations(DATA)
    def test_duplicate_rela_dyn_refused(self):
        self.use([sec(off=0x3000), sec(), PLTSEC])
        with self.assertRaises(ValueError): subject.relocations(DATA)
    def test_rela_wrong_type_refused(self):
        self.use([sec(typ=1), PLTSEC])
        with self.assertRaises(ValueError): subject.relocations(DATA)
    def test_rela_tail_refused(self):
        self.use([sec(size=25), PLTSEC])
        with self.assertRaises(ValueError): subject.relocations(DATA)
    def test_rela_truncated_refused(self):
        self.use([sec(size=24 * 400), PLTSEC])
        with self.assertRaises(ValueError): subject.relocations(DATA)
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
    def test_call_census_duplicate_text_refused(self):
        text = sec('.text', 1, 6, 0x400000, 0x2000, 16)
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), text])
        subject.fde_extents = lambda data: (None, [], [])
        with self.assertRaisesRegex(ValueError, 'exactly one .text'):
            subject.call_census(DATA, {'target': 0x401000})
    def test_registration_duplicate_relative_refused(self):
        dr = sec('.data.rel.ro', 1, 3, 0x600000, 0x2000, 0x28)
        text = sec('.text', 1, 6, 0x400000, 0x3000, 16)
        self.use([dr, text])
        rels = [{'slot': 0x600000, 'type': 8, 'addend': 0x401000},
                {'slot': 0x600000, 'type': 8, 'addend': 0x402000}]
        with self.assertRaises(ValueError):
            subject.registration_census(DATA, rels)
if __name__ == '__main__':
    unittest.main()
