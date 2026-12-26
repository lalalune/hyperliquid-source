import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import transport_alert_json_115 as packet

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


class CallerRowsTailTests(unittest.TestCase):
    def _image(self, text):
        class Img:
            starts = [0x1000]
            def text_bytes(self):
                return 0x1000, text
        return Img()

    def test_call_ending_at_text_end(self):
        text = b"\xe8" + struct.pack("<i", 0x2000 - 0x1005)
        self.assertEqual(packet.caller_rows(self._image(text), [0x2000]),
                         [("0x1000", "call", "0x2000", "0x1000")])

    def test_jmp_ending_at_text_end(self):
        text = b"\xe9" + struct.pack("<i", 0x2000 - 0x1005)
        self.assertEqual(packet.caller_rows(self._image(text), [0x2000]),
                         [("0x1000", "jmp", "0x2000", "0x1000")])

if __name__ == '__main__':
    unittest.main()
