import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import config_fetch_static as packet

def make_elf(secs, shstr_type=3):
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
    allrows = [(0,0,0,0,0,0,0)] + rows + [(shstr_off,shstr_type,0,0,shstr_file,len(names),0)]
    for no,t,f,a,off,size,link in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,0)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)

RELA = struct.pack("<QQq", 0x3000, 8, 0x4000)
TEXT = (".text",1,6,0x1000,b"\x90\x90\x90\xc3",0)

def sec(t, off, size, addr=0x2000):
    return {'name':'x','type':t,'flags':2,'address':addr,'offset':off,'size':size}

def elf_two_sections():
    return make_elf([(".rodata", 1, 2, 0x1000, b'ABCD', 0),
                     (".data", 1, 3, 0x2000, b'EFGH', 0)])

class ReadTests(unittest.TestCase):
    def test_cross_section_read_raises(self):
        with self.assertRaises(ValueError):
            packet.read(0x1002, elf_two_sections(), 4)
    def test_cross_section_string_raises(self):
        with self.assertRaises(ValueError):
            packet.read_string(0x1002, elf_two_sections(), 4)
    def test_valid_read_still_works(self):
        _off, raw = packet.read(0x1000, elf_two_sections(), 4)
        self.assertEqual(raw, b'ABCD')

if __name__ == '__main__':
    unittest.main()
