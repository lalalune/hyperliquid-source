import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import x4_drain_reachability_static as packet

def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob, link = s[:6]
        size = s[6] if len(s) > 6 else len(blob)
        off = len(body); body += blob; rows.append((no, t, f, a, off, size, link))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names),0)]
    for no,t,f,a,off,size,link in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,0)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)


class ReadAndRelaTests(unittest.TestCase):
    def test_read_crossing_section_end_raises(self):
        data = make_elf([(".text",1,6,0x1000,b"ABCD",0),(".next",1,2,0x2000,b"WXYZ",0)])
        with self.assertRaises(ValueError):
            packet.read(0x1002, data, 8)

    def test_negative_size_raises(self):
        data = make_elf([(".text",1,6,0x1000,b"ABCD",0)])
        with self.assertRaises(ValueError):
            packet.read(0x1001, data, -1)

    def test_read_within_section_still_works(self):
        data = make_elf([(".text",1,6,0x1000,b"ABCD",0)])
        self.assertEqual(packet.read(0x1001, data, 2)[1], b"BC")
        self.assertEqual(packet.read(0x1001, data)[1], b"BCD")

    def test_non_rela_section_type_raises(self):
        data = make_elf([(".rela.dyn",1,2,0x2000,struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000),0)])
        with self.assertRaises(ValueError):
            packet.rela_entries(data)

    def test_partial_rela_entry_raises(self):
        data = make_elf([(".rela.dyn",4,2,0x2000,struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000) + b"12345678",0)])
        with self.assertRaises(ValueError):
            packet.rela_entries(data)

    def test_valid_rela_still_works(self):
        data = make_elf([(".rela.dyn",4,2,0x2000,struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000),0)])
        self.assertEqual(packet.rela_entries(data), {0x3000: [(8, 0x4000)]})

if __name__ == '__main__':
    unittest.main()
