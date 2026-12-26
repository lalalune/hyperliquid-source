import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import bole_user_reply115 as packet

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

def stub_image(named, blob):
    return SimpleNamespace(named=named, blob=blob)

def image_with(dynsym_type=11, dynstr_type=3, name_off=1, dynstr=b'\0memcmp\0'):
    blob = struct.pack("<I", name_off) + b'\0'*20 + dynstr + b'\0trailing\0'
    return stub_image({'.dynsym': sec(dynsym_type, 0, 24, 0x6200),
                       '.dynstr': sec(dynstr_type, 24, len(dynstr), 0x6100)}, blob)

class DynamicSymbolTests(unittest.TestCase):
    def test_non_dynsym_section_raises(self):
        with self.assertRaises(packet.EvidenceError):
            packet.dynamic_symbol(image_with(dynsym_type=1), 0)
    def test_non_strtab_section_raises(self):
        with self.assertRaises(packet.EvidenceError):
            packet.dynamic_symbol(image_with(dynstr_type=1), 0)
    def test_index_out_of_range_raises(self):
        with self.assertRaises(packet.EvidenceError):
            packet.dynamic_symbol(image_with(), 1)
    def test_unterminated_name_raises(self):
        with self.assertRaises(packet.EvidenceError):
            packet.dynamic_symbol(image_with(dynstr=b'\0memcmp'), 0)
    def test_valid_name_still_works(self):
        self.assertEqual(packet.dynamic_symbol(image_with(), 0), 'memcmp')

if __name__ == '__main__':
    unittest.main()
