import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import table_context_producers_static as packet

def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob, link = s[:6]
        size = s[6] if len(s) > 6 else len(blob)
        entsize = s[7] if len(s) > 7 else 0
        off = len(body); body += blob; rows.append((no, t, f, a, off, size, link, entsize))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names),0,0)]
    for no,t,f,a,off,size,link,entsize in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,entsize)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)


class CensusTailTests(unittest.TestCase):
    def _census(self, blob, rows=None):
        secs = [{"name": ".text", "type": 1, "flags": 6,
                 "address": 0x1000, "offset": 0, "size": len(blob)}]
        return packet._census(blob, secs, {0x1000: (0x2000,)}, [0x1000],
                              [0x2000], lambda caller: rows or {})
    def test_truncated_e8_at_text_end_is_skipped(self):
        result, _ = self._census(b"\x90\xe8\x01\x02")
        self.assertEqual(result, {0x2000: []})
    def test_complete_e8_still_counted(self):
        disp = 0x2000 - (0x1000 + 5)
        blob = b"\xe8" + struct.pack("<i", disp)
        rows = {0x1000: ("e8" + struct.pack("<i", disp).hex(), "call 0x2000")}
        result, _ = self._census(blob, rows)
        self.assertEqual(result, {0x2000: [(0x1000, 0x1000)]})

if __name__ == '__main__':
    unittest.main()
