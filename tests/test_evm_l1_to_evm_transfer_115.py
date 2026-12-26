import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import evm_l1_to_evm_transfer_115 as packet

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

def elf_with(rela_type=4, rela_blob=RELA, text_type=1):
    return make_elf([(".text", text_type, 6, 0x1000, b'ABCD', 0),
                     (".rela.dyn", rela_type, 2, 0x2000, rela_blob, 0),
                     (".rodata", 1, 2, 0x3000, b'EFGH', 0),
                     (".dynstr", 3, 2, 0x6100, b'\0memcmp\0', 0),
                     (".dynsym", 11, 2, 0x6200, b'\0'*24, 4)])

class ImageTests(unittest.TestCase):
    def test_read_crossing_section_end_raises(self):
        image = packet.Image(elf_with(), check=False)
        with self.assertRaises(packet.ToolError):
            image.read(0x1002, 4)
    def test_word_straddling_section_end_raises(self):
        image = packet.Image(elf_with(), check=False)
        with self.assertRaises(packet.ToolError):
            image.word(0x1002)
    def test_non_rela_section_raises(self):
        with self.assertRaises(ValueError):
            packet.Image(elf_with(rela_type=1), check=False)
    def test_partial_rela_entry_raises(self):
        with self.assertRaises(ValueError):
            packet.Image(elf_with(rela_blob=RELA + b'12345678'), check=False)
    def test_duplicate_rela_offset_raises(self):
        blob = RELA + struct.pack("<QQq", 0x3000, 8, 0x5000)
        with self.assertRaises(ValueError):
            packet.Image(elf_with(rela_blob=blob), check=False)
    def test_non_progbits_text_raises(self):
        with self.assertRaises(ValueError):
            packet.Image(elf_with(text_type=3), check=False)
    def test_valid_image_still_works(self):
        image = packet.Image(elf_with(), check=False)
        self.assertEqual(image.read(0x1000, 4), b'ABCD')
        self.assertEqual(image.relative, {0x3000: 0x4000})

if __name__ == '__main__':
    unittest.main()
