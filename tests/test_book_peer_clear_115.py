import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import book_peer_clear_115 as packet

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
    im = object.__new__(packet.Image)
    im.named = named; im.blob = blob; im.relative_map = None
    return im

class ImageSectionTests(unittest.TestCase):
    def test_non_progbits_text_raises(self):
        im = stub_image({'.text': sec(3, 0, 4, 0x1000)}, b'ABCD')
        with self.assertRaises(packet.EvidenceError):
            im.text_bytes()
    def test_non_rela_section_raises(self):
        im = stub_image({'.rela.dyn': sec(1, 0, 24)}, RELA)
        with self.assertRaises(packet.EvidenceError):
            list(im.relocations())
    def test_partial_rela_entry_raises(self):
        im = stub_image({'.rela.dyn': sec(4, 0, 32)}, RELA + b'12345678')
        with self.assertRaises(packet.EvidenceError):
            list(im.relocations())
    def test_duplicate_rela_offset_raises(self):
        blob = RELA + struct.pack("<QQq", 0x3000, 8, 0x5000)
        im = stub_image({'.rela.dyn': sec(4, 0, 48)}, blob)
        with self.assertRaises(packet.EvidenceError):
            list(im.relocations())
    def test_valid_text_and_rela_still_work(self):
        im = stub_image({'.text': sec(1, 0, 4, 0x1000), '.rela.dyn': sec(4, 4, 24)},
                        b'ABCD' + RELA)
        self.assertEqual(im.text_bytes(), (0x1000, b'ABCD'))
        self.assertEqual(list(im.relocations()), [(0x3000, 8, 0x4000, 0)])

    def test_non_dynsym_dynamic_symbol_raises(self):
        blob = struct.pack("<I", 1) + b'\0'*20 + b'\0memcmp\0'
        im = stub_image({'.dynsym': sec(1, 0, 24, 0x6200), '.dynstr': sec(3, 24, 8, 0x6100)}, blob)
        with self.assertRaises(packet.EvidenceError):
            packet.dynamic_symbol(im, 0)
    def test_valid_dynamic_symbol_still_works(self):
        blob = struct.pack("<I", 1) + b'\0'*20 + b'\0memcmp\0'
        im = stub_image({'.dynsym': sec(11, 0, 24, 0x6200), '.dynstr': sec(3, 24, 8, 0x6100)}, blob)
        self.assertEqual(packet.dynamic_symbol(im, 0), 'memcmp')

if __name__ == '__main__':
    unittest.main()
