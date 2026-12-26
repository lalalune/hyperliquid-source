import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import bridge_state_serializer_115 as packet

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

def image_with(raw):
    return SimpleNamespace(read=lambda va, n: raw)

class ExtraDecodeTests(unittest.TestCase):
    def test_empty_window_raises_reject(self):
        with self.assertRaises(packet.Reject):
            packet.extra_decode(image_with(b''), 0x1000)
    def test_lone_opcode_raises_reject(self):
        with self.assertRaises(packet.Reject):
            packet.extra_decode(image_with(b'\x6b'), 0x1000)
    def test_truncated_two_byte_opcode_raises_reject(self):
        with self.assertRaises(packet.Reject):
            packet.extra_decode(image_with(b'\x0f'), 0x1000)
    def test_truncated_immediate_raises_reject(self):
        with self.assertRaises(packet.Reject):
            packet.extra_decode(image_with(b'\x69\xc0\x01'), 0x1000)
    def test_valid_imul_still_decodes(self):
        ins = packet.extra_decode(image_with(b'\x6b\xc0\x02'), 0x1000)
        self.assertEqual((ins.op, ins.imm, ins.length), ('imul3', 2, 3))

if __name__ == '__main__':
    unittest.main()
