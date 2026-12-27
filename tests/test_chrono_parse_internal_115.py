import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import chrono_parse_internal_115 as packet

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

def stub_image():
    starts = [0x1000, 0x2000]
    ends = {0x1000: 0x1100, 0x2000: 0x2100}
    def fde(va):
        for s in starts:
            if s <= va < ends[s]:
                return s, ends[s]
        raise packet.EvidenceError('address outside every FDE: %#x' % va)
    return SimpleNamespace(starts=starts, fde_ends=ends, fde=fde)

class OwnerOfTests(unittest.TestCase):
    def test_before_first_fde_raises(self):
        with self.assertRaises(packet.EvidenceError):
            packet.owner_of(stub_image(), 0x800)
    def test_past_last_fde_end_raises(self):
        with self.assertRaises(packet.EvidenceError):
            packet.owner_of(stub_image(), 0x2100)
    def test_between_fdes_raises(self):
        with self.assertRaises(packet.EvidenceError):
            packet.owner_of(stub_image(), 0x1800)
    def test_valid_owner_still_works(self):
        self.assertEqual(packet.owner_of(stub_image(), 0x1050), 0x1000)
        self.assertEqual(packet.owner_of(stub_image(), 0x20ff), 0x2000)

if __name__ == '__main__':
    unittest.main()
