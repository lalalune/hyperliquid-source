"""Fail-closed controls for packet_cell_producers_static readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import packet_cell_producers_static as subject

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
CALL = b'\xe8' + struct.pack('<i', subject.OWNERS['spawn_v4'][0] - (VA + 5))
DATA = blob((0x1000, CALL + b'\xc3' * 0xfb), (0x2000, RELA))
class PacketCellSectionExactTests(unittest.TestCase):
    def setUp(self):
        self.orig = subject.sections
        self.orig_unwind = subject.unwind_index
        subject.unwind_index = lambda data: (None, [{'start': VA}])
    def tearDown(self):
        subject.sections = self.orig
        subject.unwind_index = self.orig_unwind
    def use(self, secs):
        subject.sections = lambda data: secs
    def test_valid_readers(self):
        self.use([sec(), rela_sec()])
        self.assertEqual(subject.rela_entries(DATA),
                         {0x500000: [(8, 0x401000)]})
        self.assertEqual(subject.relative_map(DATA), {0x500000: 0x401000})
        got = subject.call_census(DATA)
        self.assertEqual(got['spawn_v4'],
                         [{'site': hex(VA), 'body': hex(VA)}])
    def test_duplicate_rela_refused(self):
        self.use([rela_sec(off=0x3000), rela_sec()])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_tail_not_dropped(self):
        self.use([rela_sec(size=25)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_wrong_type_refused(self):
        self.use([rela_sec(typ=1)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_rela_truncated_refused(self):
        self.use([rela_sec(size=24 * 400)])
        with self.assertRaises(ValueError): subject.rela_entries(DATA)
    def test_duplicate_relative_offset_refused(self):
        data = blob((0x2000, RELA + RELA))
        self.use([rela_sec(size=48)])
        with self.assertRaises(ValueError): subject.relative_map(data)
    def test_duplicate_text_refused(self):
        self.use([sec(off=0x2000), sec()])
        with self.assertRaises(ValueError): subject.call_census(DATA)
    def test_non_exec_text_refused(self):
        self.use([sec(flags=2)])
        with self.assertRaises(ValueError): subject.call_census(DATA)
    def test_truncated_text_refused(self):
        self.use([sec(size=0x4000)])
        with self.assertRaises(ValueError): subject.call_census(DATA)
    def test_truncated_e8_tail_ignored_not_crash(self):
        data = blob((0x1000, b'\xc3' * 0xfe + b'\xe8\x01'))
        self.use([sec()])
        got = subject.call_census(data)
        self.assertTrue(all(not v for v in got.values()))
    def test_truncated_lea_tail_ignored_not_crash(self):
        data = blob((0x1000, b'\xc3' * 0xfd + b'\x48\x8d\x05'))
        self.use([sec()])
        self.assertEqual(subject.lea_census(data), {})
if __name__ == '__main__':
    unittest.main()
