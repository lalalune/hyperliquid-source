import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import bridge_event_identifier_115 as packet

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

def rows_for(table, imm=0):
    cmp_row = SimpleNamespace(op='cmp', ext='imm', rm=('reg', 0), imm=imm)
    lea_row = SimpleNamespace(op='lea', rm=(None, None, None, None, table, True))
    jmp_row = SimpleNamespace(op='jmpind', rm=None)
    return [cmp_row, lea_row, jmp_row]

def image_with_offset(offset):
    return SimpleNamespace(read=lambda va, n: struct.pack('<i', offset))

class JumpTableTests(unittest.TestCase):
    def test_negative_target_raises(self):
        with self.assertRaises(packet.Reject):
            packet.tables_of(image_with_offset(-0x20), rows_for(0x10))
    def test_overflowing_target_raises(self):
        with self.assertRaises(packet.Reject):
            packet.tables_of(image_with_offset(0x20), rows_for(0xFFFFFFFFFFFFFFF0))
    def test_negative_count_raises(self):
        with self.assertRaises(packet.Reject):
            packet.tables_of(image_with_offset(0), rows_for(0x1000, imm=-2))
    def test_valid_target_still_works(self):
        self.assertEqual(packet.tables_of(image_with_offset(0x40), rows_for(0x1000)),
                         [(0x1000, 1, [0x1040])])

if __name__ == '__main__':
    unittest.main()
