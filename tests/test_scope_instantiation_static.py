import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import scope_instantiation_static as packet

def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob, link = s[:6]
        size = s[6] if len(s) > 6 else len(blob)
        entsize = s[7] if len(s) > 7 else 0
        off = len(body); body += blob; rows.append((no, t, f, a, off, size, link, entsize))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names),0,0)]
    for no,t,f,a,off,size,link,entsize in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,entsize)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)


def make_elf_load():
    # One PT_LOAD covering 4 bytes "ABCD" at 0x1000, then "WXYZ" file bytes
    # outside the segment, plus a minimal section table with .shstrtab.
    names = b"\0.shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"
    phoff = 64
    body += bytes(56)
    text_off = len(body); body += b"ABCDWXYZ"
    shstr_off = len(body); body += names
    shoff = len(body)
    rows = [(0,0,0,0,0,0),(1,3,0,0,shstr_off,len(names))]
    for no,t,f,a,off,size in rows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,0,0,1,0)
    struct.pack_into("<Q", body, 0x20, phoff)
    struct.pack_into("<Q", body, 0x28, shoff)
    struct.pack_into("<HH", body, 0x36, 56, 1)
    struct.pack_into("<HHH", body, 0x3a, 64, len(rows), 1)
    struct.pack_into("<IIQQQQQQ", body, phoff, 1, 5, text_off, 0x1000, 0x1000, 4, 4, 0x1000)
    return bytes(body)

class ElfReadOverrunTests(unittest.TestCase):
    def test_read_crossing_segment_end_raises(self):
        elf = packet.Elf(make_elf_load())
        with self.assertRaises(AssertionError):
            elf.read(0x1002, 8)
    def test_nonpositive_size_raises(self):
        elf = packet.Elf(make_elf_load())
        with self.assertRaises(AssertionError):
            elf.read(0x1001, -1)
    def test_read_within_segment_still_works(self):
        elf = packet.Elf(make_elf_load())
        self.assertEqual(elf.read(0x1001, 2), b"BC")

if __name__ == '__main__':
    unittest.main()
