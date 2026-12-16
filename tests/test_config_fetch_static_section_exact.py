"""Fail-closed controls for config_fetch_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import config_fetch_static as subject

def sec(name='.rela.dyn', typ=4, flags=2, addr=0x402000, off=0x2000, size=24):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}
def blob(*chunks):
    data = bytearray(0x4000)
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)
# rela entry: slot 0x500000, info=(sym 3 << 32) | type 8, addend 0x401000
RELA = struct.pack('<QQq', 0x500000, (3 << 32) | 8, 0x401000)
# .text at 0x400000: lea rax,[rip+0x10] -> target 0x400017
TEXTBYTES = b'\x48\x8d\x05\x10\x00\x00\x00' + b'\x90' * 9
# dynsym entry 0: name_off=1 ; dynstr: \0memcpy\0
DYNSYM = struct.pack('<I', 1) + b'\x00' * 20
DYNSTR = b'\x00memcpy\x00'
DATA = blob((0x2000, RELA), (0x2100, TEXTBYTES),
            (0x2200, DYNSYM), (0x2300, DYNSTR))
TEXT = sec('.text', 1, 6, 0x400000, 0x2100, 16)
DYNSYM_SEC = sec('.dynsym', 11, 2, 0x403000, 0x2200, 24)
DYNSTR_SEC = sec('.dynstr', 3, 2, 0x404000, 0x2300, len(DYNSTR))

class ConfigFetchSectionExactTests(unittest.TestCase):
    def setUp(self): self.orig = subject.sections
    def tearDown(self): subject.sections = self.orig
    def use(self, secs): subject.sections = lambda data: secs
    def test_valid_read_and_section_name(self):
        self.use([TEXT])
        off, raw = subject.read(0x400000, DATA, 7)
        self.assertEqual((off, raw), (0x2100, TEXTBYTES[:7]))
        self.assertEqual(subject.section_name(0x400000, DATA), '.text')
    def test_valid_rela_entries(self):
        self.use([sec()])
        self.assertEqual(subject.rela_entries(DATA),
                         {0x500000: (8, 3, 0x401000)})
    def test_valid_rip_references_and_dynsym_name(self):
        self.use([TEXT, DYNSYM_SEC, DYNSTR_SEC])
        self.assertEqual(subject.rip_references(DATA, 0x400017),
                         [0x400000])
        self.assertEqual(subject.dynsym_name(DATA, 0), 'memcpy')
    def test_missing_or_duplicate_rela_refused(self):
        self.use([])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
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
    def test_duplicate_slot_and_sht_rel_refused(self):
        data = blob((0x2000, RELA),
                    (0x2018, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(size=48)])
        with self.assertRaises(ValueError): subject.rela_entries(data)
        self.use([sec(), sec('.rel.dyn', 9, 2, 0x403000, 0x3000, 16)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_other_sht_rela_duplicate_slot_refused(self):
        # A second binding hidden in .rela.plt must refuse, while
        # a distinct .rela.plt slot keeps the census passing.
        dup = blob((0x2000, RELA),
                   (0x3000, struct.pack('<QQq', 0x500000, 8, 0x402000)))
        self.use([sec(), sec('.rela.plt', 4, 2, 0x403000, 0x3000, 24)])
        with self.assertRaises(ValueError):
            subject.rela_entries(dup)
        ok = blob((0x2000, RELA),
                  (0x3000, struct.pack('<QQq', 0x500008, 8, 0x402000)))
        self.assertEqual(len(subject.rela_entries(ok)), 1)
    def test_read_non_alloc_or_ambiguous_refused(self):
        self.use([sec('.debug', 1, 0, 0x400000, 0x2100, 16)])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        self.use([TEXT, sec('.rodata', 1, 2, 0x400000, 0x2200, 16)])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        with self.assertRaises(ValueError):
            subject.section_name(0x400000, DATA)
    def test_read_truncated_or_overlong_span_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3ff0, 0x100)])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 8)
        self.use([TEXT])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, 0x100)
    def test_read_bool_or_negative_span_refused(self):
        self.use([TEXT])
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, True)
        with self.assertRaises(ValueError):
            subject.read(0x400000, DATA, -1)
    def test_rip_references_duplicate_or_non_exec_text_refused(self):
        self.use([sec('.text', 1, 6, 0x400000, 0x3000, 16), TEXT])
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x400017)
        self.use([sec('.text', 1, 2, 0x400000, 0x2100, 16)])
        with self.assertRaises(ValueError):
            subject.rip_references(DATA, 0x400017)
    def test_dynsym_index_or_name_out_of_section_refused(self):
        self.use([DYNSYM_SEC, DYNSTR_SEC])
        with self.assertRaises(ValueError):
            subject.dynsym_name(DATA, 1)
        with self.assertRaises(ValueError):
            subject.dynsym_name(DATA, True)
        bad = blob((0x2200, struct.pack('<I', 0x100) + b'\x00' * 20),
                   (0x2300, DYNSTR))
        with self.assertRaises(ValueError):
            subject.dynsym_name(bad, 0)
if __name__ == '__main__':
    unittest.main()
