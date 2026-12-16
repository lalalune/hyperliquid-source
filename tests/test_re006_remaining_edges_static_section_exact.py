"""Fail-closed controls for re006_remaining_edges_static readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import re006_remaining_edges_static as subject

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

CALL = b'\xe8' + struct.pack('<i', 0x401000 - (VA + 5))
DATA = blob((0x1000, CALL + b'\xc3' * 0xfb))
class Re006SectionExactTests(unittest.TestCase):
    def test_valid_readers(self):
        s, raw = subject._text_blob(DATA, [sec()])
        self.assertEqual(raw[:5], CALL)
        self.assertEqual(subject._e8_call_count(raw, VA, 0x401000), 1)
        self.assertEqual(
            subject._plt_section_name(DATA, [sec(name='.plt')], VA + 8),
            '.plt')
    def test_duplicate_text_refused(self):
        with self.assertRaises(subject.PacketError):
            subject._text_blob(DATA, [sec(off=0x2000), sec()])
    def test_non_exec_text_refused(self):
        with self.assertRaises(subject.PacketError):
            subject._text_blob(DATA, [sec(flags=2)])
    def test_wrong_type_text_refused(self):
        with self.assertRaises(subject.PacketError):
            subject._text_blob(DATA, [sec(typ=8)])
    def test_truncated_text_refused(self):
        with self.assertRaises(subject.PacketError):
            subject._text_blob(DATA, [sec(size=0x4000)])
    def test_missing_text_refused(self):
        with self.assertRaises(subject.PacketError):
            subject._text_blob(DATA, [rela_sec()])
    def test_truncated_e8_tail_ignored_not_crash(self):
        raw = b'\xc3' * 0xfe + b'\xe8\x01'
        self.assertEqual(subject._e8_call_count(raw, VA, 0x401000), 0)
    def test_call_at_exact_end_counted(self):
        site = VA + 0xfb
        call = b'\xe8' + struct.pack('<i', 0x401000 - (site + 5))
        raw = b'\xc3' * 0xfb + call
        self.assertEqual(subject._e8_call_count(raw, VA, 0x401000), 1)
    def test_overlapping_plt_sections_refused(self):
        shadow = sec(name='.shadow', addr=VA, off=0x2000)
        with self.assertRaises(subject.PacketError):
            subject._plt_section_name(DATA, [shadow, sec(name='.plt')],
                                      VA + 8)
    def test_non_exec_plt_section_refused(self):
        with self.assertRaises(subject.PacketError):
            subject._plt_section_name(DATA, [sec(name='.plt', flags=2)],
                                      VA + 8)
    def test_missing_plt_section_refused(self):
        with self.assertRaises(subject.PacketError):
            subject._plt_section_name(DATA, [sec()], VA + 0x1000)
if __name__ == '__main__':
    unittest.main()
