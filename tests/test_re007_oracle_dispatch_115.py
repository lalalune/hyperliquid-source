import hashlib
import inspect
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import re007_oracle_dispatch_115 as packet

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

RELA = struct.pack("<QQq", 0x3000, 8, 0x4000)
TEXT = (".text",1,6,0x1000,b"\x90\x90\x90\xc3",0)
EH = (".eh_frame",1,2,0x5000,b"\0\0\0\0",0)
def elf_with_rela(rela_type, blob):
    hdr = bytes([1,0x1b,3,0x3b]) + struct.pack("<iI", 0x5000-0x5104, 0)
    return make_elf([TEXT, (".rela.dyn",rela_type,2,0x2000,blob,0), EH,
                     (".rodata",1,2,0x6000,b"DATA",0),
                     (".eh_frame_hdr",1,2,0x5100,hdr,0),
                     (".dynstr",3,2,0x6100,b"\0sym\0",0),
                     (".dynsym",11,2,0x6200,b"\0"*24,6),
                     (".data",1,3,0x3000,b"\0"*16,0)])


def make_image(data):
    if 'check' in inspect.signature(packet.Image.__init__).parameters:
        return packet.Image(data, check=False)
    packet.SHA256 = hashlib.sha256(data).hexdigest()
    return packet.Image(data)

class RelocationSectionTests(unittest.TestCase):
    def test_non_rela_section_type_raises(self):
        with self.assertRaises(ValueError):
            make_image(elf_with_rela(1, RELA)).relative()
    def test_partial_entry_raises(self):
        with self.assertRaises(ValueError):
            make_image(elf_with_rela(4, RELA + b"12345678")).relative()
    def test_duplicate_offset_raises(self):
        blob = RELA + struct.pack("<QQq", 0x3000, 8, 0x5000)
        with self.assertRaises(ValueError):
            make_image(elf_with_rela(4, blob)).relative()
    def test_valid_rela_still_works(self):
        image = make_image(elf_with_rela(4, RELA))
        self.assertEqual(image.relative(), {0x3000: 0x4000})

if __name__ == '__main__':
    unittest.main()
