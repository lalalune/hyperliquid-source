"""Fail-closed controls for runnerup_search_static section/relocation readers."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import runnerup_search_static as subject

TARGET = 0x401000

def sec(name, typ, flags, addr, off, size):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}

def blob(*chunks):
    data = bytearray(0x4000)
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)

def rela(*e):
    return b''.join(struct.pack('<QQq', o, i, a) for o, i, a in e)

def rel(*e):
    return b''.join(struct.pack('<QQ', o, i) for o, i in e)

def call_to(site, target=TARGET):
    return b'\xe8' + struct.pack('<i', target - (site + 5))

TEXT = sec('.text', 1, 6, 0x400000, 0x1000, 0x100)
DATA = blob((0x1000, call_to(0x400000) + b'\xc3' * 0xfb),
            (0x2000, b'REAL' + b'\0' * 0xfc),
            (0x3000, b'FAKE' + b'\0' * 0xfc))
RODATA = sec('.rodata', 1, 2, 0x402000, 0x2000, 0x100)

class SectionBytesTest(unittest.TestCase):
    def test_valid_alloc_read(self):
        self.assertEqual(
            subject._section_bytes([TEXT, RODATA], DATA, 0x402000, 0x402004),
            b'REAL')
    def test_nonalloc_shadow_does_not_win(self):
        shadow = sec('.debug', 1, 0, 0x402000, 0x3000, 0x100)
        self.assertEqual(
            subject._section_bytes([shadow, RODATA], DATA, 0x402000, 0x402004),
            b'REAL')
    def test_overlapping_alloc_shadow_is_refused(self):
        shadow = sec('.rodata2', 1, 2, 0x402000, 0x3000, 0x100)
        with self.assertRaises(subject.PacketError):
            subject._section_bytes([shadow, RODATA], DATA, 0x402000, 0x402004)
    def test_mapping_past_end_of_file_is_refused(self):
        far = sec('.rodata', 1, 2, 0x402000, 0x3ff0, 0x100)
        with self.assertRaises(subject.PacketError):
            subject._section_bytes([far], DATA, 0x402000, 0x402100)
    def test_nobits_only_is_refused(self):
        bss = sec('.bss', 8, 3, 0x402000, 0x2000, 0x100)
        with self.assertRaises(subject.PacketError):
            subject._section_bytes([bss], DATA, 0x402000, 0x402004)
    def test_inverted_range_is_refused(self):
        with self.assertRaises(subject.PacketError):
            subject._section_bytes([RODATA], DATA, 0x402010, 0x402000)

class BranchSitesTest(unittest.TestCase):
    def test_valid_call_site(self):
        direct, tail = subject._branch_sites(DATA, [TEXT], TARGET)
        self.assertEqual(direct, {0x400000})
        self.assertEqual(tail, set())
    def test_nonalloc_exec_shadow_is_refused(self):
        shadow = sec('.debug_text', 1, 4, 0x403000, 0x1000, 0x100)
        with self.assertRaises(subject.PacketError):
            subject._branch_sites(DATA, [TEXT, shadow], TARGET)
    def test_nobits_exec_is_refused(self):
        shadow = sec('.bss', 8, 7, 0x403000, 0x1000, 0x100)
        with self.assertRaises(subject.PacketError):
            subject._branch_sites(DATA, [TEXT, shadow], TARGET)
    def test_duplicate_exec_name_is_refused(self):
        shadow = sec('.text', 1, 6, 0x403000, 0x1000, 0x100)
        with self.assertRaises(subject.PacketError):
            subject._branch_sites(DATA, [TEXT, shadow], TARGET)
    def test_overlapping_exec_is_refused(self):
        shadow = sec('.plt', 1, 6, 0x400080, 0x1000, 0x100)
        with self.assertRaises(subject.PacketError):
            subject._branch_sites(DATA, [TEXT, shadow], TARGET)
    def test_exec_past_end_of_file_is_refused(self):
        far = sec('.text', 1, 6, 0x400000, 0x3f80, 0x100)
        with self.assertRaises(subject.PacketError):
            subject._branch_sites(DATA, [far], TARGET)

if __name__ == '__main__':
    unittest.main()
