"""Fail-closed controls for payload_ctor_static section readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import payload_ctor_static as subject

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

RELA = struct.pack('<QQq', 0x500000, 8, 0x401000)
CALL = b'\xe8' + struct.pack('<i', 0x401000 - (VA + 5))
DATA = blob((0x1000, CALL + b'\xc3' * 0xfb), (0x2000, RELA))
class PayloadCtorSectionExactTests(unittest.TestCase):
    def setUp(self):
        self.orig = subject.sections
    def tearDown(self):
        subject.sections = self.orig
    def use(self, secs):
        subject.sections = lambda data: secs
    def test_valid_readers(self):
        self.use([sec(), rela_sec()])
        self.assertEqual(subject._relocations(DATA),
            {0x500000: {'type': 8, 'symbol': 0, 'addend': 0x401000}})
        self.assertEqual(subject.direct_call_census(DATA, [0x401000]),
                         {'0x401000': [hex(VA)]})
    def test_duplicate_rela_refused(self):
        self.use([rela_sec(off=0x3000), rela_sec()])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_tail_not_dropped(self):
        self.use([rela_sec(size=25)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_wrong_type_refused(self):
        self.use([rela_sec(typ=1)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_rela_truncated_refused(self):
        self.use([rela_sec(size=24 * 400)])
        with self.assertRaises(ValueError): subject._relocations(DATA)
    def test_duplicate_rela_offset_refused(self):
        data = blob((0x2000, RELA + RELA))
        self.use([rela_sec(size=48)])
        with self.assertRaises(ValueError): subject._relocations(data)
    def test_duplicate_text_refused(self):
        self.use([sec(off=0x2000), sec()])
        with self.assertRaises(ValueError):
            subject.direct_call_census(DATA, [0x401000])
    def test_non_exec_text_refused(self):
        self.use([sec(flags=2)])
        with self.assertRaises(ValueError):
            subject.direct_call_census(DATA, [0x401000])
    def test_truncated_text_refused(self):
        self.use([sec(size=0x4000)])
        with self.assertRaises(ValueError):
            subject.direct_call_census(DATA, [0x401000])
    def test_call_at_exact_text_end_counted(self):
        tail = b'\xc3' * 0xfb + CALL
        data = blob((0x1000, tail))
        self.use([sec()])
        site = VA + 0xfb
        # CALL disp was computed for VA; recompute for the tail site
        call = b'\xe8' + struct.pack('<i', 0x401000 - (site + 5))
        data = blob((0x1000, b'\xc3' * 0xfb + call))
        self.assertEqual(subject.direct_call_census(data, [0x401000]),
                         {'0x401000': [hex(site)]})
if __name__ == '__main__':
    unittest.main()
