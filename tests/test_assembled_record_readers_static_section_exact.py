"""Fail-closed controls for assembled_record_readers_static readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import assembled_record_readers_static as subject

VA = 0x400000
def sec(name='.text', typ=1, flags=6, addr=VA, off=0x1000, size=0x100):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}
def blob(*chunks):
    data = bytearray(0x4000)
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)
def rela_sec(**kw):
    base = dict(name='.rela.dyn', typ=4, flags=2, addr=0x402000,
                off=0x2000, size=24)
    base.update(kw); return sec(**base)
def dynsym_sec(**kw):
    base = dict(name='.dynsym', typ=11, flags=2, addr=0x403000,
                off=0x3000, size=48)
    base.update(kw); return sec(**base)
def dynstr_sec(**kw):
    base = dict(name='.dynstr', typ=3, flags=2, addr=0x404000,
                off=0x3800, size=16)
    base.update(kw); return sec(**base)

RELA = struct.pack('<QQq', 0x500000, 8, 0x401000)
SYMS = struct.pack('<I', 0) + b'\0' * 20 + struct.pack('<I', 1) + b'\0' * 20
DATA = blob((0x1000, b'\xc3' * 0x100), (0x2000, RELA),
            (0x3000, SYMS), (0x3800, b'\0foo\0' + b'\0' * 11))
class AssembledRecordSectionExactTests(unittest.TestCase):
    def setUp(self):
        self.orig = subject.sections
        self.orig_fde = subject.fde_extents
        subject.fde_extents = lambda data: (None, [{'start': VA, 'end': VA + 0x100}], None)
    def tearDown(self):
        subject.sections = self.orig
        subject.fde_extents = self.orig_fde
    def use(self, secs):
        subject.sections = lambda data: secs
    def test_valid_readers(self):
        self.use([sec(), rela_sec(), dynsym_sec(), dynstr_sec()])
        self.assertEqual(subject._relocations(DATA),
                         {0x500000: {'type': 8, 'symbol': 0, 'addend': 0x401000}})
        self.assertEqual(subject._dynsym_name(DATA, 1), 'foo')
        got = subject.direct_call_census(DATA)
        self.assertTrue(all(not v['sites'] for v in got.values()))
    def test_duplicate_rela_refused(self):
        self.use([rela_sec(off=0x3000), rela_sec()])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_tail_refused(self):
        self.use([rela_sec(size=25)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_wrong_type_refused(self):
        self.use([rela_sec(typ=1)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_truncated_refused(self):
        self.use([rela_sec(size=24 * 400)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_duplicate_relocation_offset_refused(self):
        data = blob((0x2000, RELA + RELA))
        self.use([rela_sec(size=48)])
        with self.assertRaises(ValueError): subject._relocations(data)
    def test_duplicate_dynsym_refused(self):
        self.use([dynsym_sec(off=0x2000), dynsym_sec(), dynstr_sec()])
        with self.assertRaises(ValueError): subject._dynsym_name(DATA, 1)
    def test_dynsym_index_out_of_range_refused(self):
        self.use([dynsym_sec(), dynstr_sec()])
        with self.assertRaises(ValueError): subject._dynsym_name(DATA, 2)
        with self.assertRaises(ValueError): subject._dynsym_name(DATA, -1)
    def test_dynstr_name_out_of_range_refused(self):
        syms = struct.pack('<I', 0) + b'\0' * 20 + struct.pack('<I', 99) + b'\0' * 20
        data = blob((0x3000, syms), (0x3800, b'\0foo\0' + b'\0' * 11))
        self.use([dynsym_sec(), dynstr_sec()])
        with self.assertRaises(ValueError): subject._dynsym_name(data, 1)
    def test_dynstr_unterminated_refused(self):
        data = blob((0x3000, SYMS), (0x3800, b'\0' + b'a' * 15))
        self.use([dynsym_sec(), dynstr_sec()])
        with self.assertRaises(ValueError): subject._dynsym_name(data, 1)
    def test_duplicate_text_refused(self):
        self.use([sec(off=0x2000), sec()])
        with self.assertRaises(ValueError): subject.direct_call_census(DATA)
    def test_non_exec_text_refused(self):
        self.use([sec(flags=2)])
        with self.assertRaises(ValueError): subject.direct_call_census(DATA)
    def test_truncated_text_refused(self):
        self.use([sec(size=0x4000)])
        with self.assertRaises(ValueError): subject.direct_call_census(DATA)
if __name__ == '__main__':
    unittest.main()
