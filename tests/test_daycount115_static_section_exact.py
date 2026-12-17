"""Fail-closed controls for daycount115_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import daycount115_static as subject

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


class Daycount115SectionExactTests(unittest.TestCase):
    def test_valid_days_control(self):
        self.assertEqual(subject.days_from_civil(1970, 1, 1), 0)
        self.assertEqual(subject.days_from_civil(2024, 2, 29),
                         subject.days_from_civil(2024, 3, 1) - 1)
    def test_valid_read_exact_and_relocations_and_text(self):
        self.assertEqual(subject._read_exact(DATA, [TEXT], 0x400000, 8),
                         RELA[:8])
        self.assertEqual(subject._exact_relocations(DATA, [sec()]),
                         {0x500000: (8, 0x401000)})
        self.assertIs(subject._exact_section(DATA, [TEXT], '.text', 1, 0x6),
                      TEXT)
    def test_read_non_alloc_refused(self):
        secs = [sec('.debug', 1, 0, 0x400000, 0x2000, 16)]
        with self.assertRaises(ValueError):
            subject._read_exact(DATA, secs, 0x400000, 8)
    def test_read_non_alloc_overlap_does_not_block_alloc(self):
        secs = [sec('.debug_info', 1, 0, 0x400000, 0x3000, 16), TEXT]
        self.assertEqual(subject._read_exact(DATA, secs, 0x400000, 8),
                         RELA[:8])
    def test_read_truncated_and_bool_span_refused(self):
        secs = [sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)]
        with self.assertRaises(ValueError):
            subject._read_exact(DATA, secs, 0x400000, 8)
        with self.assertRaises(ValueError):
            subject._read_exact(DATA, [TEXT], 0x400000, True)
        with self.assertRaises(ValueError):
            subject._read_exact(DATA, [TEXT], True, 8)
        with self.assertRaises(ValueError):
            subject._read_exact(DATA, [TEXT], 0x400000, -1)
    def test_read_duplicate_alloc_mapping_refused(self):
        secs = [TEXT, sec('.text2', 1, 6, 0x400000, 0x3000, 16)]
        with self.assertRaises(ValueError):
            subject._read_exact(DATA, secs, 0x400000, 8)
    def test_rela_missing_duplicate_wrong_refused(self):
        for secs in ([], [sec(off=0x3000), sec()], [sec(typ=1)],
                     [sec(flags=0)]):
            with self.assertRaises(ValueError):
                subject._exact_relocations(DATA, secs)
    def test_rela_truncated_or_partial_entry_refused(self):
        with self.assertRaises(ValueError):
            subject._exact_relocations(DATA, [sec(size=24 * 400)])
        with self.assertRaises(ValueError):
            subject._exact_relocations(DATA, [sec(size=25)])
    def test_duplicate_slot_refused(self):
        data = blob((0x2000, RELA),
                    (0x2018, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        with self.assertRaises(ValueError):
            subject._exact_relocations(data, [sec(size=48)])
    def test_duplicate_slot_in_rela_plt_refused(self):
        data = blob((0x2000, RELA),
                    (0x2800, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        secs = [sec(), sec('.rela.plt', 4, 2, 0x403000, 0x2800, 24)]
        with self.assertRaises(ValueError):
            subject._exact_relocations(data, secs)
    def test_alloc_sht_rel_refused_non_alloc_debug_ignored(self):
        with self.assertRaises(ValueError):
            subject._exact_relocations(
                DATA, [sec(), sec('.rel.dyn', 9, 2, 0x403000, 0x2800, 24)])
        with self.assertRaises(ValueError):
            subject._exact_relocations(
                DATA, [sec(), sec('.relr.dyn', 19, 2, 0x403000, 0x2800, 8)])
        secs = [sec(), sec('.rela.debug_info', 4, 0, 0x403000, 0x2800, 24),
                sec('.relr.debug', 19, 0, 0x404000, 0x2900, 8)]
        self.assertEqual(subject._exact_relocations(DATA, secs),
                         {0x500000: (8, 0x401000)})
    def test_text_missing_duplicate_wrong_refused(self):
        for secs in ([], [TEXT, sec('.text', 1, 6, 0x401000, 0x3000, 16)],
                     [sec('.text', 1, 2, 0x400000, 0x2000, 16)],
                     [sec('.text', 4, 6, 0x400000, 0x2000, 16)],
                     [sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)]):
            with self.assertRaisesRegex(ValueError, '.text'):
                subject._exact_section(DATA, secs, '.text', 1, 0x6)
    def test_malformed_row_refused(self):
        bad = sec(); del bad['flags']
        with self.assertRaises(ValueError):
            subject._read_exact(DATA, [bad], 0x402000, 8)
        bad2 = sec(); bad2['type'] = '4'
        with self.assertRaises(ValueError):
            subject._exact_relocations(DATA, [bad2])

if __name__ == '__main__':
    unittest.main()
