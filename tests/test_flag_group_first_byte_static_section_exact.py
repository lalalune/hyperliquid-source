"""Fail-closed controls for flag_group_first_byte_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import flag_group_first_byte_static as subject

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

class FlagGroupFirstByteSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_read(self):
        self.use([TEXT])
        off, raw = subject.read(DATA, 0x400000, 8)
        self.assertEqual((off, raw), (0x2000, RELA[:8]))
    def test_valid_direct_call_sites(self):
        self.use([TEXT])
        self.assertEqual(subject.direct_call_sites(DATA), [])
    def test_missing_text_refused(self):
        self.use([])
        with self.assertRaises(ValueError):
            subject.direct_call_sites(DATA)
    def test_duplicate_text_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), TEXT])
        with self.assertRaises(ValueError):
            subject.direct_call_sites(DATA)
    def test_text_wrong_type_or_non_alloc_refused(self):
        self.use([sec('.text', 4, 6, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.direct_call_sites(DATA)
        self.use([sec('.text', 1, 0, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.direct_call_sites(DATA)
    def test_text_alloc_non_exec_refused(self):
        # An alloc but non-executable .text must refuse: the
        # census scans it for call sites, so exec is exact.
        self.use([sec('.text', 1, 2, 0x400000, 0x2000, 16)])
        with self.assertRaises(ValueError):
            subject.direct_call_sites(DATA)
    def test_text_truncated_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.direct_call_sites(DATA)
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
    def test_missing_field_rows_refused_valueerror(self):
        # A row missing a field must refuse as ValueError at
        # every entry point, not escape as KeyError.
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['flags']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        with self.assertRaises(ValueError):
            subject.direct_call_sites(DATA)
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['type']
        self.use([row])
        with self.assertRaises(ValueError):
            subject.read(DATA, 0x400000, 8)
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['name']
        with self.assertRaises(ValueError):
            subject._exact_section(DATA, [row], '.text', 1, 0x6)
        row = sec('.text', 1, 6, 0x400000, 0x2000, 16); del row['size']
        with self.assertRaises(ValueError):
            subject._exact_section(DATA, [row], '.text', 1, 0x6)

if __name__ == '__main__':
    unittest.main()
