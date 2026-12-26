import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import bit9_f3_trace_static as packet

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

class SectionTypeTests(unittest.TestCase):
    def test_non_strtab_shstrtab_raises(self):
        with self.assertRaises(ValueError):
            packet.sections(make_elf([TEXT], shstr_type=1))
    def test_valid_sections_still_parse(self):
        names = [s['name'] for s in packet.sections(make_elf([TEXT]))]
        self.assertIn('.text', names)
    def test_non_progbits_text_census_raises(self):
        secs = [{'name':'.text','type':3,'flags':2,'address':0x1000,'offset':0,'size':4}]
        with self.assertRaises(ValueError):
            packet.direct_transfer_census(b'\x90'*4, secs, None, [], 0x2000)
    def test_valid_text_census_still_works(self):
        secs = [{'name':'.text','type':1,'flags':6,'address':0x1000,'offset':0,'size':4}]
        self.assertEqual(packet.direct_transfer_census(b'\x90'*4, secs, None, [], 0x2000),
                         {'call': [], 'jmp': []})
    def test_negative_va_length_raises(self):
        secs = [{'name':'.text','type':1,'flags':6,'address':0x1000,'offset':64,'size':16}]
        with self.assertRaises(ValueError):
            packet.va_to_offset(secs, 0x1004, -1)

if __name__ == '__main__':
    unittest.main()
