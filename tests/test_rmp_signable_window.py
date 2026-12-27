import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import rmp_signable_window as packet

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


def make_window_elf(rodata_type):
    names = b"\0.rodata\0.data.rel.ro\0.shstrtab\0"
    offs = {".rodata": 1, ".data.rel.ro": 9, ".shstrtab": 22}
    body = bytearray(64); body[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HI", body, 0x12, 62, 1)
    struct.pack_into("<H", body, 0x34, 64)
    ro_off = len(body); body += b"ABCD"
    dr_off = len(body); body += b"WXYZ"
    shstr_off = len(body); body += names
    shoff = len(body)
    rows = [(0,0,0,0,0,0),
            (offs[".rodata"],rodata_type,2,0x1000,ro_off,4),
            (offs[".data.rel.ro"],1,3,0x2000,dr_off,4),
            (offs[".shstrtab"],3,0,0,shstr_off,len(names))]
    for no,t,f,a,off,size in rows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,0,0,1 if no else 0,0)
    struct.pack_into("<Q", body, 0x28, shoff)
    struct.pack_into("<HHH", body, 0x3a, 64, len(rows), len(rows) - 1)
    return bytes(body)

class SectionTypeTests(unittest.TestCase):
    def test_nobits_rodata_rejected(self):
        with self.assertRaises(AssertionError):
            packet.section_table(make_window_elf(8))
    def test_progbits_rodata_accepted(self):
        table = packet.section_table(make_window_elf(1))
        self.assertIn(".rodata", table)

if __name__ == '__main__':
    unittest.main()
