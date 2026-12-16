"""Fail-closed controls for field_adapter_byte_arm_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import field_adapter_byte_arm_static as subject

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

class FieldAdapterByteArmSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_relocations(self):
        self.use([sec()])
        self.assertEqual(subject._relocations(DATA),
                         {0x500000: (8, 0x401000)})
    def test_valid_read(self):
        self.use([TEXT])
        off, raw = subject.read(DATA, 0x400000, 8)
        self.assertEqual((off, raw), (0x2000, RELA[:8]))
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
        # A second binding hidden in .rela.plt must refuse, while
        # a distinct .rela.plt slot keeps the census passing.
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
    def test_read_malformed_section_row_refused(self):
        bad = sec('.text', 1, 6, '0x400000', 0x2000, 16)
        self.use([bad])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)

    def test_relocations_malformed_row_refused(self):
        # A second RELA row with a non-int type hiding a
        # duplicate slot, an SHT_REL row with a non-int type,
        # and a row missing "type" must all refuse as
        # ValueError instead of being skipped / KeyError.
        dup = blob((0x2000, RELA),
                   (0x3000, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        bad = sec('.rela.plt', '4', 2, 0x403000, 0x3000, 24)
        self.use([sec(), bad])
        with self.assertRaises(ValueError):
            subject._relocations(dup)
        self.use([sec(), sec('.rel.dyn', '9', 2, 0x403000, 0x3000, 16)])
        with self.assertRaises(ValueError):
            subject._relocations(DATA)
        row = sec('.rela.plt', 4, 2, 0x403000, 0x3000, 24)
        del row['type']
        self.use([sec(), row])
        with self.assertRaises(ValueError):
            subject._relocations(dup)
    def test_debug_relocation_sections_ignored(self):
        # Non-alloc debug relocation sections bind no runtime
        # slots, so they keep the census passing.
        self.use([sec(), sec('.rel.debug_info', 9, 0, 0, 0x3000, 16)])
        self.assertEqual(len(subject._relocations(DATA)), 1)
        self.use([sec(), sec('.rela.debug_info', 4, 0, 0, 0x3000, 24)])
        self.assertEqual(len(subject._relocations(DATA)), 1)

    def test_missing_field_rows_refused_valueerror(self):
        # A row missing a field must refuse as ValueError at
        # every entry point, not escape as KeyError.
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['flags']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['type']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        row = sec(); del row['name']
        with self.assertRaises(ValueError):
            subject._exact_section(DATA, [row], '.rela.dyn', 4, 0x2)
        row = sec(); del row['size']
        with self.assertRaises(ValueError):
            subject._exact_section(DATA, [row], '.rela.dyn', 4, 0x2)

    def test_other_rela_different_slot_counted_in_census(self):
        # A byte-arm binding at a different slot in .rela.plt
        # must appear in by_addend, not stay invisible.
        data = blob((0x2000, RELA),
                    (0x3000, struct.pack('<QQq', 0x500008, 8,
                                         subject.OWNER[0])))
        self.use([sec(), sec('.rela.plt', 4, 2, 0x403000, 0x3000, 24)])
        by_offset, by_addend, addend_field = subject.relocations(data)
        self.assertEqual(by_addend[subject.OWNER[0]], [0x500008])
        self.assertEqual(by_offset[0x500008], [(8, subject.OWNER[0])])
    def test_raw_occurrences_malformed_row_refused(self):
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['flags']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.raw_va_occurrences(DATA, 0x2010)
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.raw_va_occurrences(DATA, 0x2010)

    def test_text_alloc_non_exec_refused(self):
        # An alloc but non-executable .text must refuse: the
        # census scans it for call sites, so exec is exact.
        self.use([sec('.text', 1, 2, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.direct_callers(DATA)

if __name__ == '__main__':
    unittest.main()
