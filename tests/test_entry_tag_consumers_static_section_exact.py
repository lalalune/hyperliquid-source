"""Fail-closed controls for entry_tag_consumers_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import entry_tag_consumers_static as subject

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

class EntryTagConsumersSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_relocations(self):
        self.use([sec()])
        self.assertEqual(subject._relocations(DATA),
                         {0x500000: {'type': 8, 'symbol': 0,
                                     'addend': 0x401000}})
    def test_valid_read(self):
        self.use([TEXT])
        off, raw = subject.read(DATA, 0x400000, 8)
        self.assertEqual((off, raw), (0x2000, RELA[:8]))
    def test_valid_dynsym_name(self):
        sym = struct.pack('<I', 1) + bytes(20)
        data = blob((0x2000, sym), (0x2800, b'\0foo\0'))
        self.use([sec('.dynsym', 11, 2, 0x402000, 0x2000, 24),
                  sec('.dynstr', 3, 2, 0x403000, 0x2800, 5)])
        self.assertEqual(subject._dynsym_name(data, 0), 'foo')
    def test_valid_direct_call_census(self):
        self.use([TEXT])
        self.assertEqual(subject.direct_call_census(DATA, {0x401000}),
                         {'0x401000': []})
    def test_missing_rela_refused(self):
        self.use([])
        with self.assertRaises(ValueError): subject._relocations(DATA)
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
    def test_duplicate_slot_refused(self):
        data = blob((0x2000, RELA),
                    (0x2018, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(size=48)])
        with self.assertRaises(ValueError): subject._relocations(data)
    def test_sht_rel_section_refused(self):
        self.use([sec(), sec('.rel.dyn', 9, 2, 0x403000, 0x3000, 16)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_other_sht_rela_duplicate_slot_refused(self):
        dup = blob((0x2000, RELA),
                   (0x3000, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(), sec('.rela.plt', 4, 2, 0x403000, 0x3000, 24)])
        with self.assertRaises(ValueError):
            subject._relocations(dup)
        ok = blob((0x2000, RELA),
                  (0x3000, struct.pack('<QQq', 0x500008, 8, 0x402000)))
        self.assertEqual(len(subject._relocations(ok)), 1)
    def test_read_non_alloc_section_refused(self):
        self.use([sec('.debug', 1, 0, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
    def test_read_truncated_section_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
    def test_read_bool_or_negative_span_refused(self):
        self.use([TEXT])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, True)
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, -1)
    def test_read_non_alloc_overlap_does_not_block_alloc(self):
        self.use([TEXT, sec('.debug_info', 1, 0, 0x400000, 0x2000, 16)])
        off, raw = subject.read(DATA, 0x400000, 8)
        self.assertEqual((off, raw), (0x2000, RELA[:8]))
    def test_dynsym_missing_duplicate_or_wrong_type_refused(self):
        self.use([sec('.dynstr', 3, 2, 0x403000, 0x2800, 5)])
        with self.assertRaises(ValueError):
            subject._dynsym_name(DATA, 0)
        self.use([sec('.dynsym', 11, 2, 0x402000, 0x2000, 24),
                  sec('.dynsym', 11, 2, 0x404000, 0x3000, 24),
                  sec('.dynstr', 3, 2, 0x403000, 0x2800, 5)])
        with self.assertRaises(ValueError):
            subject._dynsym_name(DATA, 0)
        self.use([sec('.dynsym', 2, 2, 0x402000, 0x2000, 24),
                  sec('.dynstr', 3, 2, 0x403000, 0x2800, 5)])
        with self.assertRaises(ValueError):
            subject._dynsym_name(DATA, 0)
        self.use([sec('.dynsym', 11, 0, 0x402000, 0x2000, 24),
                  sec('.dynstr', 3, 2, 0x403000, 0x2800, 5)])
        with self.assertRaises(ValueError):
            subject._dynsym_name(DATA, 0)
    def test_dynsym_index_or_name_out_of_bounds_refused(self):
        sym = struct.pack('<I', 1) + bytes(20)
        data = blob((0x2000, sym), (0x2800, b'\0foo\0'))
        self.use([sec('.dynsym', 11, 2, 0x402000, 0x2000, 24),
                  sec('.dynstr', 3, 2, 0x403000, 0x2800, 5)])
        with self.assertRaises(ValueError):
            subject._dynsym_name(data, 1)
        with self.assertRaises(ValueError):
            subject._dynsym_name(data, True)
        # name offset past .dynstr, and unterminated name
        bad = blob((0x2000, struct.pack('<I', 9) + bytes(20)),
                   (0x2800, b'\0foo\0'))
        with self.assertRaises(ValueError):
            subject._dynsym_name(bad, 0)
        unterm = blob((0x2000, sym), (0x2800, b'\0fooX'))
        with self.assertRaises(ValueError):
            subject._dynsym_name(unterm, 0)
    def test_census_non_alloc_exec_ignored_and_truncated_refused(self):
        # A call in a non-alloc exec section binds no runtime
        # site; a truncated alloc+exec section must refuse.
        call = b'\xe8' + struct.pack('<i', 0x401000 - 0x400005)
        data = blob((0x2000, call))
        self.use([sec('.debug_exec', 1, 4, 0x400000, 0x2000, 16)])
        self.assertEqual(subject.direct_call_census(data, {0x401000}),
                         {'0x401000': []})
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.direct_call_census(DATA, {0x401000})
    def test_malformed_and_missing_field_rows_refused(self):
        bad = sec('.text', 1, 6, '0x400000', 0x2000, 16)
        self.use([bad])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['flags']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        with self.assertRaises(ValueError):
            subject.direct_call_census(DATA, {0x401000})
        row = sec('.rela.plt', 4, 2, 0x403000, 0x3000, 24); del row['type']
        self.use([sec(), row])
        with self.assertRaises(ValueError):
            subject._relocations(DATA)
        row = sec(); del row['name']
        with self.assertRaises(ValueError):
            subject._exact_section(DATA, [row], '.rela.dyn', 4, 0x2)

if __name__ == '__main__':
    unittest.main()
