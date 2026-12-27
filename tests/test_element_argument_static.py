import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import element_argument_static as packet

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

def elf_and_secs(dynstr_type=3, name_off=1, dynstr=b'\0memcmp\0'):
    # sections: null, .dynstr (idx 1), .dynsym (idx 2, sh_link=1), .shstrtab
    data = make_elf([(".dynstr", dynstr_type, 2, 0x6100, dynstr, 0),
                     (".dynsym", 11, 2, 0x6200,
                      struct.pack("<I", name_off) + b'\0'*20, 1)])
    secs = [dict(name='', type=0, flags=0, address=0, offset=0, size=0),
            dict(name='.dynstr', type=dynstr_type, flags=2, address=0x6100, offset=64, size=len(dynstr)),
            dict(name='.dynsym', type=11, flags=2, address=0x6200, offset=64 + len(dynstr), size=24)]
    return data, secs

class DynsymNameTests(unittest.TestCase):
    def test_non_strtab_link_raises(self):
        data, secs = elf_and_secs(dynstr_type=1)
        with self.assertRaises(ValueError):
            packet._dynsym_name(data, secs, 0)
    def test_index_out_of_range_raises(self):
        data, secs = elf_and_secs()
        with self.assertRaises(ValueError):
            packet._dynsym_name(data, secs, 1)
    def test_name_offset_outside_table_raises(self):
        data, secs = elf_and_secs(name_off=99)
        with self.assertRaises(ValueError):
            packet._dynsym_name(data, secs, 0)
    def test_unterminated_name_raises(self):
        data, secs = elf_and_secs(dynstr=b'\0memcmp')
        with self.assertRaises(ValueError):
            packet._dynsym_name(data, secs, 0)
    def test_valid_name_still_works(self):
        data, secs = elf_and_secs()
        self.assertEqual(packet._dynsym_name(data, secs, 0), 'memcmp')

if __name__ == '__main__':
    unittest.main()
