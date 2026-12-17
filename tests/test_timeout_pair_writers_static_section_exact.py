"""Fail-closed controls for timeout_pair_writers_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import timeout_pair_writers_static as subject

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

import hashlib
class TimeoutPairWritersSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_read_sized_and_to_section_end(self):
        self.use([TEXT])
        self.assertEqual(subject.read(0x400000, DATA, 8), RELA[:8])
        self.assertEqual(subject.read(0x400008, DATA), RELA[8:16])
    def test_valid_relocations_and_dynsym_names(self):
        sym = struct.pack('<I', 1) + bytes(20)
        data = blob((0x2000, RELA), (0x2800, sym),
                    (0x2900, b'\0foo\0'))
        self.use([sec(), sec('.dynsym', 11, 2, 0x403000, 0x2800, 24),
                  sec('.dynstr', 3, 2, 0x404000, 0x2900, 5)])
        self.assertEqual(subject.relocations(data),
                         {0x500000: [(8, 0, 0x401000)]})
        self.assertEqual(subject.dynsym_names(data), {0: 'foo'})
    def test_valid_censuses(self):
        self.use([TEXT])
        self.assertEqual(
            subject.rel32_census(DATA, {'x': 0x401000}, {}),
            {'x': []})
        self.assertEqual(
            subject.stored_ptr_refs(DATA, {'x': 0x401000}),
            {'x': []})
    def test_read_non_alloc_nobits_and_span_refused(self):
        self.use([sec('.debug', 1, 0, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        self.use([sec('.bss', 8, 3, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        self.use([TEXT])
        with self.assertRaises(ValueError):
            subject.read(0x400008, DATA, 16)
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, True)
    def test_read_truncated_refused_and_overlap_ignored(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA)
        self.use([sec('.debug_info', 1, 0, 0x400000, 0x3000, 16),
                  TEXT])
        self.assertEqual(subject.read(0x400000, DATA, 8), RELA[:8])
    def test_body_record_offset_exact(self):
        want = hashlib.sha256(RELA[:16]).hexdigest()
        self.use([TEXT])
        rec = subject.body_record(DATA, 0x400000, 0x400010, want,
                                  {0x400000: 0x400010})
        self.assertEqual(rec['file_offset'], '0x2000')
        # a second overlapping alloc section must refuse, not
        # silently win the file offset by last-match order
        self.use([TEXT, sec('.text2', 1, 6, 0x400000, 0x3000, 16)])
        with self.assertRaises(ValueError):
            subject.body_record(DATA, 0x400000, 0x400010, want,
                                {0x400000: 0x400010})
    def test_relocations_missing_duplicate_wrong_refused(self):
        self.use([])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)
        self.use([sec(off=0x3000), sec()])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)
        self.use([sec(typ=1)])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)
        self.use([sec(flags=0)])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)
    def test_relocations_duplicate_slot_and_sht_rel_refused(self):
        dup = blob((0x2000, RELA),
                   (0x3000, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(), sec('.rela.plt', 4, 2, 0x403000, 0x3000, 24)])
        with self.assertRaises(ValueError):
            subject.relocations(dup)
        self.use([sec(), sec('.rel.dyn', 9, 2, 0x403000, 0x3000, 16)])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)
    def test_relocations_partial_or_truncated_refused(self):
        self.use([sec(size=25)])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)
        self.use([sec(size=24 * 400)])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)
    def test_dynsym_missing_duplicate_wrong_refused(self):
        self.use([sec('.dynstr', 3, 2, 0x404000, 0x2900, 5)])
        with self.assertRaises(ValueError):
            subject.dynsym_names(DATA)
        self.use([sec('.dynsym', 11, 2, 0x403000, 0x2800, 24),
                  sec('.dynsym', 11, 2, 0x405000, 0x2a00, 24),
                  sec('.dynstr', 3, 2, 0x404000, 0x2900, 5)])
        with self.assertRaises(ValueError):
            subject.dynsym_names(DATA)
        self.use([sec('.dynsym', 2, 2, 0x403000, 0x2800, 24),
                  sec('.dynstr', 3, 2, 0x404000, 0x2900, 5)])
        with self.assertRaises(ValueError):
            subject.dynsym_names(DATA)
    def test_dynsym_name_out_of_bounds_refused(self):
        sym = struct.pack('<I', 99) + bytes(20)
        data = blob((0x2800, sym), (0x2900, b'\0foo\0'))
        self.use([sec('.dynsym', 11, 2, 0x403000, 0x2800, 24),
                  sec('.dynstr', 3, 2, 0x404000, 0x2900, 5)])
        with self.assertRaises(ValueError):
            subject.dynsym_names(data)
        sym = struct.pack('<I', 1) + bytes(20)
        data = blob((0x2800, sym), (0x2900, b'\0fooX'))
        with self.assertRaises(ValueError):
            subject.dynsym_names(data)
    def test_rel32_census_text_exact(self):
        self.use([])
        with self.assertRaisesRegex(ValueError, 'exactly one .text'):
            subject.rel32_census(DATA, {'x': 0x401000}, {})
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), TEXT])
        with self.assertRaisesRegex(ValueError, 'exactly one .text'):
            subject.rel32_census(DATA, {'x': 0x401000}, {})
        self.use([sec('.text', 1, 2, 0x400000, 0x2000, 16)])
        with self.assertRaisesRegex(ValueError, 'unexpected type/flags'):
            subject.rel32_census(DATA, {'x': 0x401000}, {})
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaisesRegex(ValueError, 'runs outside'):
            subject.rel32_census(DATA, {'x': 0x401000}, {})
    def test_stored_ptr_non_alloc_ignored_truncated_refused(self):
        ptr = struct.pack('<Q', 0x401000)
        data = blob((0x2000, ptr))
        self.use([sec('.debug', 1, 0, 0x400000, 0x2000, 16)])
        self.assertEqual(
            subject.stored_ptr_refs(data, {'x': 0x401000}), {'x': []})
        self.use([sec('.data', 1, 3, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.stored_ptr_refs(DATA, {'x': 0x401000})
    def test_malformed_and_missing_field_rows_refused(self):
        bad = sec('.text', 1, 6, '0x400000', 0x2000, 16)
        self.use([bad])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16)
        del row['flags']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        with self.assertRaises(ValueError):
            subject.stored_ptr_refs(DATA, {'x': 0x401000})
        row = sec(); del row['name']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)

    def test_stored_ptr_negative_size_refused(self):
        self.use([sec('.data', 1, 3, 0x400000, 0x2000, -1)])
        with self.assertRaises(ValueError):
            subject.stored_ptr_refs(DATA, {'x': 0x401000})
    def test_alloc_relr_refused_non_alloc_ignored(self):
        self.use([sec(), sec('.relr.dyn', 19, 2, 0x402000, 0x2100, 8)])
        with self.assertRaises(ValueError):
            subject.relocations(DATA)
        self.use([sec(), sec('.relr.debug', 19, 0, 0x402000, 0x2100, 8)])
        self.assertIsInstance(subject.relocations(DATA), dict)

if __name__ == '__main__':
    unittest.main()
