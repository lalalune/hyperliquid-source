"""Fail-closed controls for family_callers_static .text census."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import family_callers_static as subject

TARGET = 0x401000
VA = 0x400000

def sec(name='.text', typ=1, flags=6, addr=VA, off=0x1000, size=0x100):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': addr, 'offset': off, 'size': size}

def blob(*chunks):
    data = bytearray(0x4000)
    for off, payload in chunks:
        data[off:off + len(payload)] = payload
    return bytes(data)

def call_to(site, target=TARGET):
    return b'\xe8' + struct.pack('<i', target - (site + 5))

DATA = blob((0x1000, call_to(VA) + b'\xc3' * 0xfb))

class FamilyCallersSectionExactTests(unittest.TestCase):
    def scan(self, data=DATA, secs=None):
        return subject._raw_ref_scan(data, secs or [sec()], {TARGET}, {})

    def test_valid_call_found(self):
        self.assertEqual(self.scan()[TARGET]['call'], [VA])

    def test_duplicate_text_refused(self):
        shadow = sec(addr=VA, off=0x2000)
        with self.assertRaises(subject.PacketError):
            self.scan(secs=[shadow, sec()])

    def test_non_alloc_text_refused(self):
        with self.assertRaises(subject.PacketError):
            self.scan(secs=[sec(flags=4)])

    def test_non_exec_text_refused(self):
        with self.assertRaises(subject.PacketError):
            self.scan(secs=[sec(flags=2)])

    def test_nobits_text_refused(self):
        with self.assertRaises(subject.PacketError):
            self.scan(secs=[sec(typ=8)])

    def test_truncated_text_refused(self):
        with self.assertRaises(subject.PacketError):
            self.scan(secs=[sec(size=0x4000)])

    def test_negative_offset_refused(self):
        with self.assertRaises(subject.PacketError):
            self.scan(secs=[sec(off=-0x1000)])

    def test_missing_text_refused(self):
        with self.assertRaises(subject.PacketError):
            self.scan(secs=[sec(name='.rodata', flags=2)])

    def test_bool_size_refused(self):
        with self.assertRaises(subject.PacketError):
            self.scan(secs=[sec(size=True)])

    def test_truncated_e8_at_tail_ignored(self):
        data = blob((0x1000, b'\xc3' * 0xfe + b'\xe8\x00'))
        self.assertEqual(self.scan(data)[TARGET]['call'], [])

    def test_lea7_at_exact_end_found(self):
        site = VA + 0x100 - 7
        payload = b'\x48\x8d\x05' + struct.pack('<i', TARGET - (site + 7))
        data = blob((0x1000 + 0x100 - 7, payload))
        # the 6-byte sub-pattern at site+1 is also a raw candidate
        self.assertEqual(self.scan(data)[TARGET]['lea'], [site, site + 1])

    def test_lea6_at_exact_end_found(self):
        site = VA + 0x100 - 6
        payload = b'\x8d\x05' + struct.pack('<i', TARGET - (site + 6))
        data = blob((0x1000 + 0x100 - 6, payload))
        self.assertEqual(self.scan(data)[TARGET]['lea'], [site])

if __name__ == '__main__':
    unittest.main()
